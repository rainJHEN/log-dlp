import json
import logging
import math
import re
import threading
from collections import Counter

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from log_dlp import __version__
from log_dlp.archive import Entry
from log_dlp.config import Config
from log_dlp.detector import detect
from log_dlp.pipeline import archive_error_record, error_record, process
from log_dlp.redact import redact
from log_dlp.sink import ANCHOR_INDEX, SinkUnavailable, doc_id
from log_dlp.watcher import ConfigWatcher

log = logging.getLogger("dlp")

_RID = re.compile(r"(?<![A-Za-z0-9_])rid=([A-Za-z0-9_.:-]{1,64})")


PEPPER_CHANGED = "金鑰換過了"
ARCHIVE_FAILED = "封存寫入失敗"
ANCHORS_PENDING = "錨點未送進 ES"


def degraded(cfg: Config, pepper_status: str | None = None) -> list[str]:
    """功能降級清單：沒有金鑰而有類型設成 hmac 時，那些類型實際以 mask 處理；
    pepper_status（admin.pepperwatch 的結果）是 "changed" 時，新舊 log 的代號串不起來。"""
    uses_hmac = "hmac" in cfg.builtin.values() or any(r.action == "hmac" for r in cfg.custom)
    items = ["hmac→mask"] if uses_hmac and cfg.pepper is None else []
    if pepper_status == "changed":
        items.append(PEPPER_CHANGED)
    return items


class RejectedByStore(Exception):
    pass


class BadRequest(Exception):
    pass


def _rid(record, config: Config) -> str:
    text = record.get(config.message_key) if isinstance(record, dict) else None
    m = _RID.search(text) if isinstance(text, str) else None
    if not m:
        return "-"
    try:
        # rid 本身若長得像個資（例如手機號碼）就不記
        return "-" if detect(m.group(1), config) else m.group(1)
    except Exception:
        return "-"


def _as_record(raw) -> dict:
    return raw if isinstance(raw, dict) else {}


def _archive_date(raw) -> float | None:
    """封存列的 date：原始紀錄的 date 是有限的數字（不含布林值）才用，其他一律 None。"""
    value = raw.get("date") if isinstance(raw, dict) else None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        value = float(value)
    except OverflowError:
        return None
    return value if math.isfinite(value) else None


def _log_error(rid: str, exc: BaseException) -> None:
    # 例外訊息與 __context__ 都可能含個資：只記 rid 與類型
    log.error("處理失敗 rid=%s error=%s", rid, type(exc).__name__)


class Stats:
    def __init__(self):
        self._lock = threading.Lock()
        self.processed = self.errors = self.dropped = 0
        self.by_type: Counter = Counter()

    def add(self, processed: int, errors: int, findings: list[dict]) -> None:
        with self._lock:
            self.processed += processed
            self.errors += errors
            self.dropped += sum(1 for f in findings if f["action"] == "drop")
            self.by_type.update(f["type"] for f in findings)

    def snapshot(self) -> dict:
        with self._lock:
            return {"processed": self.processed, "errors": self.errors, "dropped": self.dropped,
                    "by_type": dict(self.by_type)}


class ArchiveState:
    """封存的執行狀態：最近一次寫入是否成功、還沒送進 ES 的錨點。"""

    def __init__(self, archive, anchor_sink):
        self.archive, self.anchor_sink = archive, anchor_sink
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self.last_write_ok: bool | None = None
        self._pending: list = []

    def append(self, entries: list) -> None:
        """整批寫進封存（fsync）；任何失敗都轉成 SinkUnavailable（整批 503，不送 ES）。"""
        try:
            anchors = self.archive.append(entries)
        except Exception as e:
            # 例外訊息不記，只記類型
            log.error("封存寫入失敗 error=%s", type(e).__name__)
            self.last_write_ok = False
            raise SinkUnavailable() from None
        self.last_write_ok = True
        if self.anchor_sink is not None:
            with self._lock:
                self._pending.extend(anchors)

    def flush_anchors(self) -> None:
        """把錨點依序送進 ES；送不進去就留在佇列，下一批再補送，不擋 ingest。"""
        if self.anchor_sink is None:
            return
        # 送的時候不拿佇列的鎖，ES 慢時 /healthz 不會跟著卡住
        with self._flush_lock:
            while True:
                with self._lock:
                    if not self._pending:
                        return
                    anchor = self._pending[0]
                try:
                    self.anchor_sink.index_one(ANCHOR_INDEX, anchor.to_json(), doc_id=str(anchor.seq))
                except Exception as e:
                    log.error("錨點送進 ES 失敗 error=%s", type(e).__name__)
                    return
                with self._lock:
                    self._pending.pop(0)

    def status(self) -> dict:
        with self._lock:
            pending = len(self._pending)
        return {"enabled": True, "last_write_ok": self.last_write_ok, "anchors_pending": pending}


def _write(sink, docs: list[tuple[str, dict]]) -> list[int]:
    try:
        return sink.write(docs)
    except SinkUnavailable:
        raise
    except Exception as e:
        log.error("寫入失敗 error=%s", type(e).__name__)
        raise SinkUnavailable() from None


def create_app(watcher: ConfigWatcher, sink, store=None, admin_token: str | None = None,
               pepper_watch=None, lookup_log=None, rate_limit=None, archive=None,
               anchor_sink=None, supervisor=None, demo_login: bool = False) -> FastAPI:
    """archive（archive.ArchiveWriter）有給時，每批先整批寫進加密封存（fsync）才送 ES，封存失敗整批 503；
    ES 文件多帶 dlp.archive_id（＝doc_id）。封存開不開以啟動時為準，設定熱重載不會開關封存。
    anchor_sink（有 index_one(index, doc, doc_id) 的物件，通常就是同一個 EsSink）把簽章錨點寫進
    archive-anchors index；寫不進去先留在記憶體，下一批再補送。
    store（admin.store.ConfigStore）有給時才掛上 /admin 設定畫面與管理 API；
    admin_token 是本機以外的來源打開畫面要用的存取碼（見 admin.api）；
    pepper_watch（admin.pepperwatch.PepperWatch）有給時才偵測金鑰被換掉；
    lookup_log（admin.lookup.LookupLog）有給時才開放查代號，rate_limit 是換算次數上限；
    supervisor（admin.supervisor.SupervisorDeps）是主管調閱頁的相依，沒給時調閱頁顯示尚未啟用；
    demo_login 為真（Demo 模式）時才開放 /admin/login 的帳號密碼登入。"""
    app = FastAPI(title="log-dlp", version=__version__)
    if store is not None:
        from log_dlp.admin.api import install
        from log_dlp.admin.demo_login import DemoLoginDeps

        install(app, watcher, store, admin_token, pepper_watch, lookup_log, rate_limit, supervisor,
                DemoLoginDeps(enabled=demo_login))
    stats = Stats()
    arc = ArchiveState(archive, anchor_sink) if archive is not None else None

    def _tag(_id: str, doc: dict) -> dict:
        if arc is not None:
            doc["dlp"]["archive_id"] = _id
        return doc

    def ingest(batch: list) -> int:
        cfg = watcher.current()
        docs, entries, findings, failed = [], [], [], set()
        for i, raw in enumerate(batch):
            _id = doc_id(raw)
            try:
                if not isinstance(raw, dict):
                    raise TypeError()
                result = process(raw, cfg, archive=True) if arc is not None else process(raw, cfg)
                doc = result.redacted_record
                findings.extend(result.findings)
                kind, content = "record", result.archive_record
            except Exception as e:
                _log_error(_rid(raw, cfg), e)
                doc = error_record(_as_record(raw), e, cfg)
                kind = "error"
                content = archive_error_record(_as_record(raw), e, cfg) if arc is not None else None
                failed.add(i)
            docs.append((_id, _tag(_id, doc)))
            if arc is not None:
                entries.append(Entry(_id, kind, content, _archive_date(raw)))
        if arc is not None:
            arc.append(entries)  # 先封存（fsync）才送 ES；失敗整批 503
        rejected = _write(sink, docs)
        if rejected:
            # ES 拒收的那幾筆第一次就已封存，這裡只改送錯誤記錄，不重複封存
            retry = []
            for i in rejected:
                exc = RejectedByStore()
                _log_error(_rid(batch[i], cfg), exc)
                _id = docs[i][0]
                retry.append((_id, _tag(_id, error_record(_as_record(batch[i]), exc, cfg))))
            if _write(sink, retry):
                raise SinkUnavailable()
            failed.update(rejected)
        if arc is not None:
            arc.flush_anchors()
        stats.add(len(batch), len(failed), findings)
        return len(batch)

    def scan(body) -> dict:
        cfg = watcher.current()
        if isinstance(body, dict) and isinstance(body.get("text"), str):
            text = body["text"]
            try:
                # 預覽：不算真代號，否則 /scan 等於沒有次數上限的換算工具
                redacted, found = redact(text, detect(text, cfg), cfg, preview=True)
            except Exception as e:
                _log_error("-", e)
                raise
            return {"redacted": redacted, "findings": [
                {"path": "text", "type": f.type, "detector": f.detector, "action": f.action,
                 "start": f.start, "end": f.end} for f in found]}
        if isinstance(body, dict) and isinstance(body.get("record"), dict):
            record = body["record"]
            try:
                result = process(record, cfg, preview=True)
            except Exception as e:
                _log_error(_rid(record, cfg), e)
                raise
            redacted = {k: v for k, v in result.redacted_record.items() if k != "dlp"}
            return {"redacted": redacted, "findings": result.findings}
        raise BadRequest()

    async def _json(request: Request):
        try:
            return json.loads(await request.body())
        except (ValueError, RecursionError):
            raise BadRequest() from None

    @app.post("/ingest")
    async def ingest_endpoint(request: Request):
        try:
            batch = await _json(request)
        except BadRequest:
            batch = None
        if not isinstance(batch, list):
            return JSONResponse({"error": "本體必須是 JSON 陣列"}, status_code=400)
        try:
            n = await run_in_threadpool(ingest, batch)
        except SinkUnavailable:
            return JSONResponse({"error": "無法寫入儲存端"}, status_code=503)
        except Exception as e:
            # 不交給框架，避免輸出含個資的例外訊息與堆疊
            _log_error("-", e)
            return JSONResponse({"error": type(e).__name__}, status_code=500)
        return {"accepted": n}

    @app.post("/scan")
    async def scan_endpoint(request: Request):
        try:
            return await run_in_threadpool(scan, await _json(request))
        except BadRequest:
            return JSONResponse({"error": "需要 {\"text\": 字串} 或 {\"record\": 物件}"}, status_code=422)
        except Exception as e:
            # 已由 scan() 記錄；不交給框架，避免輸出堆疊
            return JSONResponse({"error": type(e).__name__}, status_code=500)

    @app.get("/healthz")
    def healthz():
        cfg = watcher.current()
        error = watcher.error
        items = degraded(cfg, pepper_watch.status(cfg.pepper) if pepper_watch is not None else None)
        archive_status = arc.status() if arc is not None else {
            "enabled": False, "last_write_ok": None, "anchors_pending": 0}
        if archive_status["last_write_ok"] is False:
            items.append(ARCHIVE_FAILED)
        if archive_status["anchors_pending"] > 0:
            items.append(ANCHORS_PENDING)
        return {"status": "degraded" if error or items else "ok", "version": __version__,
                "config_version": cfg.version, "config_error": error, "degraded": items,
                "archive": archive_status}

    @app.get("/stats")
    def stats_endpoint():
        return {**stats.snapshot(), "version": __version__, "config_version": watcher.current().version}

    return app
