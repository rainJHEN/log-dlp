"""主管調閱原文頁（/admin/archive）的路由與存取控制。

- 和設定畫面共用 admin.enabled、admin.allow_from 與同源檢查（api._base_checks）；設定畫面關掉時這裡也關。
- 主管存取碼（DLP_SUPERVISOR_TOKEN）是這些檢查之外再加的一道，**沒有本機例外**：
  在畫面輸入框輸入存取碼（POST /admin/archive/api/login），換得 session，之後每個 API 請求帶
  `X-Archive-Session`。主管 session 與設定畫面 session 各自一份，互不通用。
- 沒設存取碼（或太短）時不隨機產生、不印出：登入與所有 API 回 404 並說明怎麼啟用；頁面本身仍可載入。
- 存取碼只放在請求本體，不進任何回應、log、例外訊息。輸錯有次數上限（被擋的不佔名額）。
- 用代號調閱（POST /admin/archive/api/lookup）：驗證 → ES 找封存編號 → 解開封存 → 原因先脫敏 →
  **先寫調閱紀錄（本機 fsync）成功才回原文**（fail-closed，比照查代號的 LookupLog）。
  紀錄另送 ES 的 audit-archive index 讓 Kibana 查得到；ES 寫失敗不擋調閱，只記在 pending_es（畫面會提示）。
- 封存完整性檢查（POST /admin/archive/api/verify）：只看密文的雜湊鏈與簽章，不解密、不需原因、不寫調閱紀錄；
  ES 連得上時順便和 ES 的錨點、封存編號對照，連不上照樣檢查本機。
"""
from __future__ import annotations

import json
import logging
import re
import threading
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, time, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Callable

from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse

from ..archive.reader import read_records
from ..archive.verify import VerifyReport, _local_iso, verify
from ..config import Config
from ..detector import detect
from ..pseudonym import CODE_LEN
from ..redact import redact
from ..sink import MAX_ES_IDS, SinkUnavailable
from ..watcher import ConfigWatcher
from .api import NO_CACHE, STATIC_DIR, ApiError, _Access, _base_checks, _body, _str, client_host
from .jsonl import append_line_fsync, recent_jsonl
from .lookup import RateLimit, pseudonym_types
from .store import _local_now

if TYPE_CHECKING:
    from ..archive.keys import ArchiveKeys
    from ..sink import EsSink

log = logging.getLogger("dlp")

SUP_OFF = "調閱原文尚未啟用：請在 .env 設定 DLP_SUPERVISOR_TOKEN（至少 24 個字元）後重啟閘門"
SUP_ARCHIVE_OFF = "封存沒有啟用（設定檔 output.archive.enabled），沒有原文可以調閱"
SUP_BAD_TOKEN = "主管存取碼不正確"
SUP_TOO_FREQUENT = "嘗試太頻繁，請稍後再試"
SUP_NEED_LOGIN = "請先輸入主管存取碼"
SUP_BAD_CODE = "代號格式不對：請貼上 Kibana 裡看到的代號，例如 ID_3f9a1c0be27d"
SUP_NEED_REASON = "請寫下調閱原因（至少 5 個字）"
SUP_BAD_RANGE = "時間範圍不正確"
SUP_ES_DOWN = "Elasticsearch 連不上，暫時無法調閱"
SUP_AUDIT_FAILED = "無法寫入調閱紀錄，這次不顯示原文；請確認設定資料夾可以寫入"
SUP_ARCHIVE_UNREADABLE = "封存讀不到，暫時無法調閱；請確認封存資料夾可以讀取"
SUP_VERIFY_UNREADABLE = "封存讀不到，無法檢查；請確認封存資料夾可以讀取"

VERIFY_EMPTY = "這段範圍沒有封存紀錄"
VERIFY_NOT_COMPARED = "（沒有和 Elasticsearch 對照）"
VERIFY_TOO_MANY = f"（Elasticsearch 裡這段範圍的 log 超過 {MAX_ES_IDS:,} 筆，沒有逐筆對照；可以縮小日期範圍再檢查）"
VERIFY_IDS_FAILED = "（Elasticsearch 的 log 編號讀不到，沒有逐筆對照；簽章有對照）"
_DAY_RE = re.compile(r"\d{4}-\d{2}-\d{2}")

CHAIN_EMPTY = "沒有找到資料，不需要檢查封存鏈"
CHAIN_UNREADABLE = "封存讀不到，無法檢查這幾筆所在的封存鏈"

SESSION_HEADER = "X-Archive-Session"
PREFIX = "/admin/archive"
LOGIN_PER_MINUTE = 10
MAX_ITEMS = 500
MIN_REASON = 5
AUDIT_FILE = "archive-lookups.jsonl"
AUDIT_INDEX = "audit-archive"
AUDIT_FIELDS = ("time", "code", "start", "end", "reason", "count")


class AuditLog:
    """調閱紀錄：每行一筆 {"time","code","start","end","reason","count"}，不記原文；原因由呼叫端先脫敏。
    先寫本機（fsync，寫不進去丟 OSError），再送 ES 的 audit-archive（失敗只把 pending_es 加一）。"""

    def __init__(self, path: str | Path, *, es: EsSink | None, clock: Callable[[], datetime] = _local_now):
        self.path = Path(path)
        self.es = es
        self.pending_es = 0
        self._clock = clock
        self._lock = threading.Lock()

    def record(self, entry: dict) -> None:
        row = {"time": self._clock().isoformat(timespec="seconds"),
               **{k: entry[k] for k in AUDIT_FIELDS if k != "time"}}
        append_line_fsync(self.path, json.dumps(row, ensure_ascii=False).encode("utf-8") + b"\n", self._lock)
        if self.es is None:
            return
        try:
            self.es.index_one(AUDIT_INDEX, row)
        except Exception as e:  # ES 寫失敗不擋調閱：本機已有紀錄，只記數
            with self._lock:
                self.pending_es += 1
            log.warning("調閱紀錄送 Elasticsearch 失敗（%s），本機已寫入", type(e).__name__)

    def recent(self, n: int = 20) -> list[dict]:
        """最近 n 筆，新的在前；讀不懂的行略過。檔案不存在回空清單，讀不到丟 OSError。"""
        return recent_jsonl(self.path, n, _audit_entry)


def _audit_entry(e: dict) -> dict | None:
    count = e.get("count")
    if (all(isinstance(e.get(k), str) for k in AUDIT_FIELDS[:-1])
            and isinstance(count, int) and not isinstance(count, bool) and count >= 0):
        return {k: e[k] for k in AUDIT_FIELDS}
    return None


def _code_re(cfg: Config) -> re.Pattern:
    """目前假名化類型的前綴加 12 個小寫 hex；沒有任何假名化類型時什麼都不收。"""
    prefixes = "|".join(re.escape(cfg.hmac_prefix[t]) for t, _ in pseudonym_types(cfg))
    return re.compile(rf"(?:{prefixes})[0-9a-f]{{{CODE_LEN}}}" if prefixes else r"(?!)")


def _parse_time(text: str) -> datetime:
    """含時區的 ISO 時間；看不懂或沒有時區都算時間範圍不正確。"""
    try:
        t = datetime.fromisoformat(text)
    except ValueError:
        raise ApiError(422, SUP_BAD_RANGE) from None
    if t.utcoffset() is None:
        raise ApiError(422, SUP_BAD_RANGE)
    return t


def _local_day(ts: float) -> date | None:
    try:
        return datetime.fromtimestamp(ts).astimezone().date()
    except (OSError, OverflowError, ValueError):
        return None


def _chain_status(archive_dir: str, keys: ArchiveKeys, dates: list[float], files: list[str]) -> dict:
    """這幾筆所在的封存鏈是否完整：對結果涵蓋的日期檔跑 verify（不和 ES 對照，求快）。
    日期檔以寫入當下的本機日期命名，和 log 的 date 可能差到跨日，所以前後各多看一天；
    找到的紀錄實際所在的日期檔（例如停機後補送、寫在好幾天後的檔）也一定涵蓋。"""
    days = [d + timedelta(days=k) for d in map(_local_day, dates) if d is not None for k in (-1, 1)]
    days += [date.fromisoformat(name[:10]) for name in files]
    if not days:
        return {"ok": True, "summary": CHAIN_EMPTY}
    try:
        report = verify(archive_dir, keys.public_key(),
                        start=min(days), end=max(days))
    except OSError:
        return {"ok": False, "summary": CHAIN_UNREADABLE}
    if report.ok:
        summary = "這幾筆所在的封存鏈完整、簽章正確"
        if report.unanchored:
            summary += f"；封存最後 {report.unanchored} 筆尚未簽章"
        return {"ok": True, "summary": summary}
    return {"ok": False, "summary": f"這幾筆所在的封存鏈發現 {len(report.problems)} 個問題，例如："
                                    f"{report.problems[0].message}"}


def _parse_day(data: dict, key: str) -> date | None:
    """選填的本機日期 YYYY-MM-DD；沒給、null 或空字串表示那一端不限。"""
    value = data.get(key)
    if value is None or value == "":
        return None
    if not isinstance(value, str) or not _DAY_RE.fullmatch(value):
        raise ApiError(422, SUP_BAD_RANGE)
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise ApiError(422, SUP_BAD_RANGE) from None


def _minute(iso: str) -> str:
    return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M")


def _verify_summary(report: VerifyReport, ids_note: str) -> str:
    """一句話的結果，例如「2026-11-01 09:00～2026-11-01 18:30 共 1,234 筆：鏈完整、簽章正確；最後 12 筆尚未簽章」。"""
    head = ""
    if report.count and report.first_time and report.last_time:
        head = f"{_minute(report.first_time)}～{_minute(report.last_time)} 共 {report.count:,} 筆："
    elif report.count:
        head = f"共 {report.count:,} 筆："
    if report.problems:
        text = f"{head}發現 {len(report.problems)} 個問題"
    elif not report.count:
        text = VERIFY_EMPTY
    else:
        text = f"{head}鏈完整、簽章正確"
        if report.unanchored:
            text += f"；最後 {report.unanchored:,} 筆尚未簽章"
    if report.breaks:
        text += f"；中間開過 {len(report.breaks)} 次新鏈"
    if not report.es_checked:
        text += VERIFY_NOT_COMPARED
    else:
        text += ids_note
    return text


def _verify_checks(report: VerifyReport, es_state: str) -> list[dict]:
    """完整性檢查分成三道，各自寫出檢查了多少、結果如何；有問題時看得出是哪一道抓到的。
    status：ok 通過、fail 抓到問題、partial 只做了一部分、skip 這次沒做。
    es_state：none 沒設 ES、down 連不上、full 全部對照、too_many log 編號太多、ids_failed 編號讀不到。"""
    found = {key: sum(1 for p in report.problems if p.check == key) for key in ("chain", "signature", "es")}

    def item(key, title, status, detail):
        return {"key": key, "title": title, "status": status, "detail": detail, "problems": found[key]}

    if found["chain"]:
        chain = item("chain", "① 逐筆重算指紋", "fail",
                     f"發現 {found['chain']} 個問題：有紀錄被改過、刪掉或順序不對")
    elif not report.count:
        chain = item("chain", "① 逐筆重算指紋", "skip", VERIFY_EMPTY)
    else:
        chain = item("chain", "① 逐筆重算指紋", "ok",
                     f"{report.count:,} 筆，每一筆重新算指紋、對上前一筆，全部對得上")

    tail = f"；最後 {report.unanchored:,} 筆在最後一個章之後，下次蓋章才會包含" if report.unanchored else ""
    if found["signature"]:
        sig = item("signature", "② 驗證簽章", "fail",
                   f"發現 {found['signature']} 個問題：有章是假的，或章和封存對不上")
    elif not report.anchors:
        sig = item("signature", "② 驗證簽章", "skip",
                   "還沒蓋過章（閘門每 100 筆或每 60 秒蓋一次）" if report.count else "沒有章需要驗證")
    else:
        sig = item("signature", "② 驗證簽章", "ok",
                   f"封存裡全部 {report.anchors:,} 個章都是用封存的簽章金鑰蓋的，蓋章的那一筆也對得上{tail}")

    title = "③ 跟 Elasticsearch 對照"
    if found["es"]:
        es = item("es", title, "fail",
                  f"發現 {found['es']} 個問題：Elasticsearch 有的，封存裡卻沒有（封存可能被刪掉一部分）")
    elif es_state == "none":
        es = item("es", title, "skip", "沒有設定 Elasticsearch，這次沒有對照")
    elif es_state == "down":
        es = item("es", title, "skip", "連不上 Elasticsearch，這次沒有對照")
    else:
        anchors = f"Elasticsearch 存的全部 {report.es_anchor_count or 0:,} 個章都對得上"
        if es_state == "too_many":
            es = item("es", title, "partial", f"{anchors}；這段範圍的 log 超過 {MAX_ES_IDS:,} 筆，"
                                              "沒有逐筆對照（縮小日期範圍就會做）")
        elif es_state == "ids_failed":
            es = item("es", title, "partial", f"{anchors}；log 編號讀不到，沒有逐筆對照")
        else:
            es = item("es", title, "ok", f"{anchors}，{report.es_id_count or 0:,} 筆 log 也都在封存裡找得到")
    return [chain, sig, es]


@dataclass
class SupervisorDeps:
    """主管頁的相依。token 為 None 時主管頁不開放；archive_dir 為 None 表示封存沒有啟用。
    audit 是調閱紀錄；沒有時調閱一律不回原文。"""
    token: str | None = field(default=None, repr=False)
    archive_dir: str | None = None
    keys: ArchiveKeys | None = field(default=None, repr=False)
    es: EsSink | None = None
    audit: AuditLog | None = None
    login_limit: RateLimit = field(default_factory=lambda: RateLimit(per_minute=LOGIN_PER_MINUTE))


def supervisor_router(watcher: ConfigWatcher, deps: SupervisorDeps, access: _Access | None) -> APIRouter:
    """access 是主管 session 的那一份 _Access（由 api.install 依 deps.token 建好，Demo 登入頁也用同一份）；
    None 表示沒設主管存取碼，主管頁不開放。"""

    def guard(request: Request, host: str = Depends(client_host)) -> None:
        _base_checks(request, host, watcher.current())
        path = request.url.path
        if not path.startswith(PREFIX + "/api/"):
            return  # 頁面沒有資料，可以先載入
        if access is None:
            raise ApiError(404, SUP_OFF)
        if path == PREFIX + "/api/login":
            return
        if not access.session_ok(request.headers.get(SESSION_HEADER)):
            raise ApiError(403, SUP_NEED_LOGIN)

    router = APIRouter(prefix=PREFIX, dependencies=[Depends(guard)])

    def state() -> dict:
        cfg = watcher.current()
        enabled = deps.archive_dir is not None
        return {"enabled": enabled, "message": None if enabled else SUP_ARCHIVE_OFF,
                "prefixes": [cfg.hmac_prefix[t] for t, _ in pseudonym_types(cfg)],
                "recent": deps.audit.recent(20) if deps.audit is not None else [],
                "audit_pending_es": deps.audit.pending_es if deps.audit is not None else 0}

    def check(start: date | None, end: date | None) -> dict:
        if deps.archive_dir is None or deps.keys is None:
            raise ApiError(409, SUP_ARCHIVE_OFF)
        if start is not None and end is not None and start > end:
            raise ApiError(422, SUP_BAD_RANGE)
        es_anchors, es_ids, ids_note = None, None, ""
        es_state = "none" if deps.es is None else "down"
        if deps.es is not None:
            # 封存日期檔與 log 的 date 都用本機日期；end 那天整天都算
            lo = datetime.combine(start, time.min).astimezone() if start is not None else None
            hi = datetime.combine(end + timedelta(days=1), time.min).astimezone() if end is not None else None
            try:
                es_anchors = deps.es.anchors()
            except SinkUnavailable:  # ES 連不上照樣檢查本機
                es_anchors = None
            if es_anchors is not None:
                try:
                    es_ids = deps.es.archive_ids(lo, hi)
                    ids_note = VERIFY_TOO_MANY if es_ids is None else ""
                    es_state = "too_many" if es_ids is None else "full"
                except SinkUnavailable:  # 只有編號讀不到：簽章照樣對照
                    es_ids, ids_note, es_state = None, VERIFY_IDS_FAILED, "ids_failed"
        try:
            report = verify(deps.archive_dir, deps.keys.public_key(), start=start, end=end,
                            es_anchors=es_anchors, es_ids=es_ids)
        except OSError:
            raise ApiError(503, SUP_VERIFY_UNREADABLE) from None
        return {**asdict(report), "summary": _verify_summary(report, ids_note),
                "checks": _verify_checks(report, es_state)}

    def lookup(code: str, start_text: str, end_text: str, reason: str) -> dict:
        cfg = watcher.current()
        if deps.archive_dir is None or deps.keys is None:
            raise ApiError(409, SUP_ARCHIVE_OFF)
        if not _code_re(cfg).fullmatch(code):
            raise ApiError(422, SUP_BAD_CODE)
        if len(reason.strip()) < MIN_REASON:
            raise ApiError(422, SUP_NEED_REASON)
        start, end = _parse_time(start_text), _parse_time(end_text)
        if start >= end:
            raise ApiError(422, SUP_BAD_RANGE)
        if deps.es is None:
            raise ApiError(503, SUP_ES_DOWN)
        try:
            hits = deps.es.search_archive_ids(code, start, end, MAX_ITEMS + 1)
        except SinkUnavailable:
            raise ApiError(503, SUP_ES_DOWN) from None
        truncated = len(hits) > MAX_ITEMS
        dates: dict[str, float | None] = {}
        for archive_id, when in hits[:MAX_ITEMS]:
            dates.setdefault(archive_id, when)  # 同一個編號只留第一次出現（ES 已依 date 排好）
        try:
            found = read_records(deps.archive_dir, deps.keys, set(dates), start, end)
        except OSError:
            raise ApiError(503, SUP_ARCHIVE_UNREADABLE) from None
        items = []
        for archive_id, when in dates.items():
            f = found.get(archive_id)
            status = "missing" if f is None else ("ok" if f.ok else "tampered")
            items.append({"archive_id": archive_id, "date": _local_iso(when) if when is not None else None,
                          "status": status, "record": f.content if status == "ok" else None})
        chain = _chain_status(deps.archive_dir, deps.keys, [w for w in dates.values() if w is not None],
                              [f.file for f in found.values() if f.file])
        # 原因可能寫了身分證等個資，先跑一次閘門的脫敏再存
        safe_reason, _ = redact(reason, detect(reason, cfg), cfg, preview=True)
        if deps.audit is None:
            raise ApiError(503, SUP_AUDIT_FAILED)
        try:
            deps.audit.record({"code": code, "start": start_text, "end": end_text, "reason": safe_reason,
                               "count": len(items)})
        except OSError:
            raise ApiError(503, SUP_AUDIT_FAILED) from None
        return {"items": items, "count": len(items), "truncated": truncated, "chain": chain}

    @router.get("")
    def page():
        return FileResponse(STATIC_DIR / "archive.html", headers=NO_CACHE)

    @router.post("/api/login")
    async def login(request: Request):
        code = _str(await _body(request), "token")
        if not deps.login_limit.allow():
            raise ApiError(429, SUP_TOO_FREQUENT)
        if not access.code_ok(code):
            raise ApiError(403, SUP_BAD_TOKEN)
        return {"session": access.new_session()}

    @router.get("/api/state")
    async def state_endpoint():
        return await run_in_threadpool(state)

    @router.post("/api/lookup")
    async def lookup_endpoint(request: Request):
        data = await _body(request)
        args = (_str(data, "code"), _str(data, "start"), _str(data, "end"), _str(data, "reason"))
        return await run_in_threadpool(lookup, *args)

    @router.post("/api/verify")
    async def verify_endpoint(request: Request):
        data = await _body(request)
        start, end = _parse_day(data, "start"), _parse_day(data, "end")
        return await run_in_threadpool(check, start, end)

    return router
