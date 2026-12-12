"""設定調整畫面（/admin）的路由與管理 API。

- 存取限制：`admin.enabled` 為假回 404；連線來源不在 `admin.allow_from` 回 403。
- 一次性存取碼：來源是本機（127.0.0.1、::1）不用；其他允許的來源（例如 docker 網路閘道，
  同一台電腦上的其他容器也是從這裡進來）要先打開閘門啟動時印出的 `/admin?token=…`，
  導回 `/admin#s=<session>`，畫面把 session 放進 sessionStorage，每個 /admin/api/ 請求帶
  `X-Admin-Session`。不用 cookie：cookie 不分埠，同一台電腦別的埠的網站（例如 :8000）也會收到。
  自訂標頭讓跨站請求必須先問（OPTIONS），這裡一律不允許。存取碼不進任何回應、不進 access log。
- 貼上的 log（試跑的 text）只在記憶體裡用，不寫檔、不進 log、不計入 /stats、不送儲存端。
- 錯誤一律回 `{"error": 白話訊息}`；log 只記例外類型，不記內容。
"""
import ipaddress
import json
import logging
import os
import secrets
import threading
from collections import OrderedDict
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from ..config import Config, ConfigError, default_config, parse_config
from ..pseudonym import normalize, pseudonym
from ..watcher import ConfigWatcher
from .ai import MSG_DISABLED, AiError, AiSuggestion, ai_enabled, suggest
from .edits import EditError, apply_edit
from .lookup import LookupLog, RateLimit, pseudonym_types
from .patterns import check_pattern, infer
from .pepperwatch import PepperWatch
from .store import ConfigStore, Conflict, StoreUnavailable
from .trial import check_examples, release_options, trial
from .view import action_labels, describe_changes, rules_view

log = logging.getLogger("dlp")

STATIC_DIR = Path(__file__).parent / "static"
# 頁面與 js/css 每次都跟閘門確認有沒有新版（靠 etag，沒變就回 304）：
# 沒寫的話瀏覽器會自己猜快取多久，升級閘門後可能新的 html 配到舊的 js
NO_CACHE = {"Cache-Control": "no-cache"}

MAX_BODY = 64 * 1024
MAX_TEXT = 10_000
MAX_EXAMPLES = 20
MAX_EXAMPLE_LEN = 200

FORBIDDEN = "只允許從閘門所在的電腦打開設定畫面；要開放給其他電腦，請在設定檔的 admin.allow_from 加入位址"
NOT_FOUND = "找不到這個頁面"
TOO_LARGE = "送出的內容太大（上限 64 KB），請只貼需要的那幾行"
BAD_BODY = "送出的內容格式不正確，請重新整理再試"
TEXT_TOO_LONG = "貼上的文字太長（上限 10,000 字），請只貼需要的那幾行"
TOO_MANY_EXAMPLES = "例子與不該遮的例子各最多 20 個"
EXAMPLE_TOO_LONG = "每個例子最多 200 字"
NAME_TOO_LONG = "名稱最多 200 字"
CANNOT_INFER = "這個格式程式推不出來，可以交給 AI 或用進階自己寫"
NO_VERSION = "找不到這一版，請重新整理"
NOT_SAVABLE = "這條規則還不能儲存，請看下面的說明"
EXAMPLES_FAILED = "有例子經過閘門處理後的結果不符合預期，請看每個例子的結果"
FAILED = "處理失敗，請再試一次"
CONFLICT = "設定剛被改過，請重新整理再改"
NOT_FROM_PAGE = "這個請求不是從設定畫面送出的，已拒絕"
NOT_JSON = "送出的內容必須是 JSON（Content-Type: application/json）"
NOT_ALLOWED = "不支援這種操作"
PEPPER_NOT_CHANGED = "金鑰沒有換過，不需要確認"
PEPPER_UNWRITABLE = "無法記下新的金鑰，警告會繼續顯示；請確認設定資料夾可以寫入"
PEPPER_ACK_SUMMARY = "確認金鑰已更換"
LOOKUP_OFF = "假名化未啟用"
LOOKUP_TOO_FREQUENT = "換算太頻繁，請稍後再試"
LOOKUP_NOT_PSEUDONYM = "這個類型沒有設定為假名化，無法換算"
LOOKUP_NO_VALUE = "請輸入號碼"
LOOKUP_VALUE_TOO_LONG = "號碼最多 200 字"
LOOKUP_UNWRITABLE = "無法寫入換算紀錄，這次不提供代號；請確認設定資料夾可以寫入"
LOOKUP_UNREADABLE = "讀不到換算紀錄，請確認設定資料夾可以讀取"
LOOKUP_UNKNOWN_TYPE = "unknown"  # 換算紀錄裡代替不認得的類型（不把任意輸入寫進檔案）
MAX_LOOKUP_VALUE = 200
NEED_CODE = ("請用閘門啟動時印出的網址打開設定畫面（「設定畫面網址」那一行，網址後面帶有存取碼）；"
             "docker compose 部署請執行 docker compose logs processor 找這一行。閘門重新啟動後要用新的網址")

SESSION_HEADER = "X-Admin-Session"
MAX_SESSIONS = 20
MIN_TOKEN_LEN = 24
SHORT_TOKEN = "DLP_ADMIN_TOKEN 少於 24 個字元，不採用；這次改用隨機產生的存取碼"


def admin_token(env: Mapping[str, str] | None = None) -> str:
    """存取碼：環境變數 DLP_ADMIN_TOKEN 有值且至少 24 個字元就用它，否則每次啟動隨機產生。"""
    value = ((os.environ if env is None else env).get("DLP_ADMIN_TOKEN") or "").strip()
    if value and len(value) < MIN_TOKEN_LEN:
        log.warning(SHORT_TOKEN)
        value = ""
    return value or secrets.token_urlsafe(24)


class HideAccessCode(logging.Filter):
    """uvicorn access log 裡 /admin 網址的整段查詢字串換成 ***：存取碼只在啟動時印一次
    （不只認 token=，%74oken= 這類編碼寫法也遮得到）。"""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(_hide_query(a) if isinstance(a, str) else a for a in record.args)
        return True


def _hide_query(value: str) -> str:
    if _is_admin_path(value.split("?", 1)[0]) and "?" in value:
        return value.split("?", 1)[0] + "?***"
    return value


class _Login(Exception):
    """用存取碼打開：導回 /admin（存取碼不留在網址列）；session 放在網址片段 #s=…，
    片段不會送到伺服器、不進 log，由畫面存進這個分頁的 sessionStorage（依埠隔開，不像 cookie）。"""

    def __init__(self, session: str | None):
        super().__init__()
        self.session = session


def _login_response(_request: Request, exc: _Login) -> RedirectResponse:
    return RedirectResponse(f"/admin#s={exc.session}" if exc.session else "/admin", status_code=303)


class _Access:
    """存取碼與已登入的 session（只放記憶體，最多 MAX_SESSIONS 個，閘門重開就失效）。"""

    def __init__(self, token: str):
        self._token = token.encode("utf-8")
        self._sessions: OrderedDict[str, None] = OrderedDict()

    def code_ok(self, code: str) -> bool:
        return bool(code) and secrets.compare_digest(code.encode("utf-8"), self._token)

    def new_session(self) -> str:
        sid = secrets.token_urlsafe(24)
        self._sessions[sid] = None
        while len(self._sessions) > MAX_SESSIONS:
            self._sessions.popitem(last=False)
        return sid

    def revoke(self, sid: str | None) -> None:
        """登出：作廢這個 session。不認得的、空的都不做事（不透露 session 有沒有效）。"""
        if not sid:
            return
        given = sid.encode("utf-8")
        for known in list(self._sessions):  # 和 session_ok 一樣逐一以固定時間比對
            if secrets.compare_digest(given, known.encode("utf-8")):
                self._sessions.pop(known, None)

    def session_ok(self, sid: str | None) -> bool:
        if not sid:
            return False
        given = sid.encode("utf-8")
        found = False
        for known in list(self._sessions):  # 逐一以固定時間比對，不用字典查找
            found |= secrets.compare_digest(given, known.encode("utf-8"))
        return found

_RULE_OPS = ("add_custom", "update_custom")


class ApiError(Exception):
    def __init__(self, status: int, message: str, **extra: Any):
        super().__init__(message)
        self.status, self.message, self.extra = status, message, extra


def api_error_response(_request: Request, exc: ApiError) -> JSONResponse:
    return JSONResponse({"error": exc.message, **exc.extra}, status_code=exc.status)


def client_host(request: Request) -> str:
    """連線的來源位址（不看 X-Forwarded-For 等可偽造的標頭）；測試用 dependency_overrides 換掉。"""
    return request.client.host if request.client else ""


def _is_admin_path(path: str) -> bool:
    return path == "/admin" or path.startswith("/admin/")


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _origin(scheme: str, netloc: str) -> tuple[str, str, int] | None:
    """(scheme, 小寫主機, 埠)；看不懂時回 None。"""
    try:
        parts = urlsplit(f"//{netloc}")
        port = parts.port
    except ValueError:
        return None
    if not parts.hostname or parts.username is not None or parts.password is not None:
        return None
    scheme = scheme.lower()
    return scheme, parts.hostname.lower(), port if port is not None else _DEFAULT_PORTS.get(scheme, -1)


def _host_is_local_name(hostname: str, host_names: tuple[str, ...]) -> bool:
    """Host 只接受 IP、localhost 或 admin.host_names 列出的名稱：別的網域名稱可能是 DNS rebinding。"""
    if hostname == "localhost" or hostname in host_names:
        return True
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        return False
    return True


_FORWARDED_SCHEMES = {"http", "https"}


def _own_scheme(request: Request, host: str, trusted_proxies: tuple[str, ...]) -> str:
    """自己的 scheme：連線來源（socket，不看 X-Forwarded-For）在 admin.trusted_proxies 裡，而且
    X-Forwarded-Proto 是 http／https 時才採用它（反向代理對外是 https、對閘門是 http 的情況）；否則用閘門看到的。"""
    if trusted_proxies and _allowed(host, trusted_proxies):
        forwarded = request.headers.get("x-forwarded-proto", "").strip().lower()
        if forwarded in _FORWARDED_SCHEMES:
            return forwarded
    return request.url.scheme


def _same_origin(request: Request, host_names: tuple[str, ...], scheme: str | None = None) -> bool:
    """擋跨站請求與 DNS rebinding：Host 必須是 IP、localhost 或 admin.host_names 裡的名稱；
    有 Origin 時須與自己相同；瀏覽器標明 cross-site 的一律拒絕。scheme 沒給時用閘門看到的。"""
    own = _origin(scheme or request.url.scheme, request.headers.get("host", ""))
    if own is None or not _host_is_local_name(own[1], host_names):
        return False
    if request.headers.get("sec-fetch-site", "").lower() == "cross-site":
        return False
    origin = request.headers.get("origin")
    if origin is None:
        return True
    parts = urlsplit(origin)
    return bool(parts.scheme) and not parts.path and _origin(parts.scheme, parts.netloc) == own


def _address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        addr = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr


def _allowed(host: str, allow_from: tuple[str, ...]) -> bool:
    addr = _address(host)
    return addr is not None and any(addr in ipaddress.ip_network(entry, strict=False) for entry in allow_from)


def _loopback(host: str) -> bool:
    addr = _address(host)
    return addr is not None and addr.is_loopback


# ---- 本體與欄位檢查 -------------------------------------------------------------

async def _body(request: Request) -> dict:
    # 只收 application/json：text/plain、表單等「簡單請求」瀏覽器不會先問，別的網站可以直接送
    ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if ctype != "application/json":
        raise ApiError(415, NOT_JSON)
    length = request.headers.get("content-length", "")
    if length.isdigit() and int(length) > MAX_BODY:
        raise ApiError(413, TOO_LARGE)
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > MAX_BODY:
            raise ApiError(413, TOO_LARGE)
        chunks.append(chunk)
    try:
        data = json.loads(b"".join(chunks))
    except (ValueError, RecursionError):
        raise ApiError(422, BAD_BODY) from None
    if not isinstance(data, dict):
        raise ApiError(422, BAD_BODY)
    _check_examples_limits(data)
    if isinstance(data.get("op"), dict):
        _check_examples_limits(data["op"])
    return data


def _check_examples_limits(data: Mapping) -> None:
    for key in ("examples", "counter_examples"):
        values = data.get(key)
        if values is None:
            continue
        if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
            raise ApiError(422, BAD_BODY)
        if len(values) > MAX_EXAMPLES:
            raise ApiError(422, TOO_MANY_EXAMPLES)
        if any(len(v) > MAX_EXAMPLE_LEN for v in values):
            raise ApiError(422, EXAMPLE_TOO_LONG)
    name = data.get("name")
    if isinstance(name, str) and len(name) > MAX_EXAMPLE_LEN:
        raise ApiError(422, NAME_TOO_LONG)


def _text(data: Mapping) -> str:
    text = data.get("text")
    if not isinstance(text, str):
        raise ApiError(422, BAD_BODY)
    if len(text) > MAX_TEXT:
        raise ApiError(422, TEXT_TOO_LONG)
    return text


def _int(data: Mapping, key: str) -> int:
    value = data.get(key)
    if type(value) is not int:
        raise ApiError(422, BAD_BODY)
    return value


def _str(data: Mapping, key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str):
        raise ApiError(422, BAD_BODY)
    return value


def _op(data: Mapping) -> dict:
    op = data.get("op")
    if not isinstance(op, dict):
        raise ApiError(422, BAD_BODY)
    return op


def _list(data: Mapping, key: str) -> list[str]:
    return list(data.get(key) or [])


# ---- 共用 ----------------------------------------------------------------------

async def _call(fn: Callable, *args) -> Any:
    """同步工作放到執行緒池；已知的例外轉成白話回應，其他例外只記類型。"""
    try:
        return await run_in_threadpool(fn, *args)
    except ApiError:
        raise
    except (EditError, ConfigError) as e:
        message = str(e)
    except Conflict as e:
        raise ApiError(409, str(e)) from None
    except (StoreUnavailable, AiError) as e:
        raise ApiError(503, str(e)) from None
    except Exception as e:
        log.error("管理 API 處理失敗 error=%s", type(e).__name__)
        raise ApiError(500, FAILED) from None
    raise ApiError(422, message)


def _rule_check(config: Config, op: Mapping) -> tuple[bool, list[str], list[dict]]:
    """自訂規則儲存前的檢查：規則本身（能用、不會太慢、例子認得出）＋閘門實際處理例子的結果。

    先檢查規則是否太慢，通過才拿例子實際跑閘門，免得太慢的規則卡住執行緒。"""
    examples, counters = _list(op, "examples"), _list(op, "counter_examples")
    pattern = op.get("pattern")
    problems: list[str] = []
    pattern_ok = True
    if isinstance(pattern, str):
        result = check_pattern(pattern, examples, counters)
        if result.problems:
            return False, list(result.problems), []
        pattern_ok = result.ok
        if result.missed:
            problems.append(f"有 {len(result.missed)} 個要遮的例子這條規則認不出來")
        if result.wrongly_matched:
            problems.append(f"有 {len(result.wrongly_matched)} 個不該遮的例子會被這條規則認出來")
    rows = check_examples(config, op["name"], examples, counters)
    ok = pattern_ok and all(row["ok"] for row in rows)
    if not ok and not problems:
        problems.append(EXAMPLES_FAILED)
    return ok, problems, rows


def _speed_check(op: Mapping) -> None:
    """試跑前先確認新規則不會太慢（貼上的文字最長 10,000 字，太慢的規則會卡住閘門）。"""
    if op.get("op") in _RULE_OPS and isinstance(op.get("pattern"), str):
        result = check_pattern(op["pattern"], [], [])
        if result.problems:
            raise ApiError(422, NOT_SAVABLE, problems=list(result.problems))


def _base_checks(request: Request, host: str, cfg: Config) -> None:
    """設定畫面與主管調閱頁共用的三項檢查：admin.enabled、admin.allow_from、同源。"""
    if not cfg.admin_enabled:
        raise ApiError(404, NOT_FOUND)
    if not _allowed(host, cfg.admin_allow_from):
        raise ApiError(403, FORBIDDEN)
    if not _same_origin(request, cfg.admin_host_names, _own_scheme(request, host, cfg.admin_trusted_proxies)):
        raise ApiError(403, NOT_FROM_PAGE)


def admin_router(watcher: ConfigWatcher, store: ConfigStore, access: _Access,
                 pepper_watch: PepperWatch | None = None, lookup_log: LookupLog | None = None,
                 rate_limit: RateLimit | None = None) -> APIRouter:
    """lookup_log 有給時才開放查代號（帶設定檔啟動的閘門才有）；沒給或設定關掉時回 404。"""
    rate_limit = rate_limit or RateLimit()

    def guard(request: Request, host: str = Depends(client_host)) -> None:
        cfg = watcher.current()
        _base_checks(request, host, cfg)
        # 127.0.0.1 若列在 trusted_proxies（代理和閘門同一台、轉到本機），從它來的就是外面的人，不算本機
        local = _loopback(host) and not _allowed(host, cfg.admin_trusted_proxies)
        if request.method == "GET" and request.url.path == "/admin" and "token" in request.query_params:
            if access.code_ok(request.query_params["token"]):
                raise _Login(access.new_session())
            if local:
                raise _Login(None)  # 本機不需要存取碼：閘門重開後的舊網址也讓它打開
            raise ApiError(403, NEED_CODE)
        # 頁面與靜態檔沒有資料，可以先載入；資料都在 API，本機以外的來源每個請求都要帶 session
        if (not local and request.url.path.startswith("/admin/api/")
                and not access.session_ok(request.headers.get(SESSION_HEADER))):
            raise ApiError(403, NEED_CODE)

    router = APIRouter(prefix="/admin", dependencies=[Depends(guard)])

    def current() -> tuple[str, str, Config]:
        text, etag = store.current()
        try:
            cfg = parse_config(text)
        except ConfigError:
            cfg = watcher.current()  # 設定檔被手動改壞：顯示閘門正在用的設定
        return text, etag, cfg

    def snapshot_config(number: int) -> Config:
        try:
            text = store.snapshot(number)
        except KeyError:
            raise ApiError(404, NO_VERSION) from None
        return parse_config(text)

    def pepper_status(pepper: str | None) -> str:
        # 金鑰以閘門正在用的設定為準；沒有指紋紀錄（只當函式庫使用）時不偵測換過
        if pepper_watch is None:
            return "ok" if pepper else "missing"
        return pepper_watch.status(pepper)

    def state() -> dict:
        _, etag, cfg = current()
        versions = store.history()
        latest = {"number": versions[0].number, "time": versions[0].time} if versions else None
        rows = rules_view(cfg)
        running = watcher.current()  # 金鑰以閘門正在用的設定為準
        return {"etag": etag, "version": latest, "ai_enabled": ai_enabled(),
                "pseudonym": {"status": pepper_status(running.pepper)},
                "action_labels": action_labels(running),
                "lookup": lookup_state(),
                "mask": [asdict(r) for r in rows["mask"]], "not_mask": [asdict(r) for r in rows["not_mask"]]}

    # ---- 查代號：以閘門正在用的設定與金鑰換算，代號才會與實際輸出相同 ----
    def lookup_on(cfg: Config) -> bool:
        return lookup_log is not None and cfg.admin_lookup_enabled

    def lookup_state() -> dict:
        cfg = watcher.current()
        return {"enabled": lookup_on(cfg),
                "types": [{"type": t, "label": label} for t, label in pseudonym_types(cfg)]}

    def lookup_record(type_: str, ok: bool) -> None:
        try:
            lookup_log.record(type_, ok)
        except OSError as e:
            log.warning("寫入換算紀錄失敗：%s", type(e).__name__)
            raise ApiError(503, LOOKUP_UNWRITABLE) from None

    def do_lookup(type_: str, value: str) -> dict:
        # 輸入的號碼只在這裡用：不進 log、不進紀錄、不進錯誤訊息
        cfg = watcher.current()
        if not lookup_on(cfg):
            raise ApiError(404, NOT_FOUND)
        known = set(cfg.builtin) | {r.name for r in cfg.custom}
        recorded_type = type_ if type_ in known else LOOKUP_UNKNOWN_TYPE
        if not rate_limit.allow():
            lookup_record(recorded_type, False)
            raise ApiError(429, LOOKUP_TOO_FREQUENT)
        if type_ not in dict(pseudonym_types(cfg)):
            error = ApiError(422, LOOKUP_NOT_PSEUDONYM)
        elif len(value) > MAX_LOOKUP_VALUE:
            error = ApiError(422, LOOKUP_VALUE_TOO_LONG)
        elif not normalize(type_, value):
            # 只有空白、連字號或（手機）沒有數字：換出來的代號對不到任何人，拿去搜尋會誤以為查無紀錄
            error = ApiError(422, LOOKUP_NO_VALUE)
        elif not cfg.pepper:
            error = ApiError(503, LOOKUP_OFF)
        else:
            code = pseudonym(cfg.pepper, type_, value, cfg.hmac_prefix[type_])
            lookup_record(type_, True)  # 紀錄寫進去才回代號
            return {"code": code}
        lookup_record(recorded_type, False)
        raise error

    def lookups() -> dict:
        if not lookup_on(watcher.current()):
            raise ApiError(404, NOT_FOUND)
        try:
            return {"items": lookup_log.recent()}
        except OSError as e:
            log.warning("讀取換算紀錄失敗：%s", type(e).__name__)
            raise ApiError(503, LOOKUP_UNREADABLE) from None

    ack_lock = threading.Lock()

    def pepper_ack(etag: str) -> dict:
        # 設定內容不變所以 etag 也不變：同時按兩次確認，靠鎖與鎖內重新判斷只留一筆紀錄
        with ack_lock:
            pepper = watcher.current().pepper
            if pepper_watch is None or pepper_status(pepper) != "changed":
                raise ApiError(409, PEPPER_NOT_CHANGED)
            text, current_etag, _ = current()
            if etag != current_etag:
                raise ApiError(409, CONFLICT)
            store.save(text, etag, PEPPER_ACK_SUMMARY)  # 修改紀錄留一筆（設定內容不變）
            try:
                pepper_watch.acknowledge(pepper)
            except OSError as e:
                log.warning("記下新的金鑰指紋失敗：%s", type(e).__name__)
                raise ApiError(503, PEPPER_UNWRITABLE) from None
        return state()

    def candidate(op: Mapping) -> Config:
        text, _, _ = current()
        new_text, _ = apply_edit(text, op)
        return parse_config(new_text)

    def do_trial(text: str, op: dict | None) -> dict:
        if op is None:
            cfg = current()[2]
        else:
            _speed_check(op)
            cfg = candidate(op)
        redacted, marks = trial(cfg, text)
        return {"redacted": redacted, "marks": [asdict(m) for m in marks]}

    def do_check(body: dict) -> dict:
        op = {**body, "op": "update_custom" if "old_name" in body else "add_custom"}
        _str(op, "name")
        ok, problems, rows = _rule_check(candidate(op), op)
        return {"ok": ok, "problems": problems, "rows": rows}

    def do_apply(op: dict, etag: str) -> dict:
        text, current_etag, _ = current()
        if etag != current_etag:  # 先回報衝突：要重新整理的話，其他問題不用先看（存檔時仍會再比一次）
            raise ApiError(409, CONFLICT)
        new_text, summary = apply_edit(text, op)
        if op.get("op") in _RULE_OPS:
            ok, problems, rows = _rule_check(parse_config(new_text), op)
            if not ok:
                raise ApiError(422, NOT_SAVABLE, problems=problems, rows=rows)
        store.save(new_text, etag, summary)
        return state()

    def history_changes(number: int) -> dict:
        new = snapshot_config(number)
        earlier = [v.number for v in store.history() if v.number < number]
        # 第 1 版（或前面的版本都讀不到）時與預設設定相比
        old = snapshot_config(max(earlier)) if earlier else default_config()
        return {"changes": [asdict(c) for c in describe_changes(old, new)]}

    def revert_preview(number: int) -> dict:
        target = snapshot_config(number)
        return {"changes": [asdict(c) for c in describe_changes(current()[2], target)]}

    def revert(number: int, etag: str) -> dict:
        try:
            store.revert(number, etag)
        except KeyError:
            raise ApiError(404, NO_VERSION) from None
        return state()

    def ai_suggest(examples: list[str], counters: list[str], name: str | None) -> dict:
        if not ai_enabled():
            raise ApiError(503, MSG_DISABLED)
        result: AiSuggestion = suggest(examples, counters, name)
        return asdict(result)

    def do_infer(examples: list[str]) -> dict:
        result = infer(examples)
        if result is None:
            raise ApiError(422, CANNOT_INFER)
        return asdict(result)

    # ---- 頁面 ----
    @router.get("")
    def page():
        return FileResponse(STATIC_DIR / "index.html", headers=NO_CACHE)

    @router.get("/static/{name}")
    def static(name: str):
        files = {p.name: p for p in STATIC_DIR.iterdir() if p.is_file()}
        if name not in files:
            raise ApiError(404, NOT_FOUND)
        return FileResponse(files[name], headers=NO_CACHE)

    # ---- API ----
    @router.get("/api/state")
    async def state_endpoint():
        return await _call(state)

    @router.post("/api/trial")
    async def trial_endpoint(request: Request):
        body = await _body(request)
        op = _op(body) if "op" in body else None
        return await _call(do_trial, _text(body), op)

    @router.post("/api/release-options")
    async def release_options_endpoint(request: Request):
        body = await _body(request)
        text, start, end = _text(body), _int(body, "start"), _int(body, "end")
        cfg = await _call(lambda: current()[2])
        return {"options": await _call(release_options, cfg, text, start, end)}

    @router.post("/api/infer")
    async def infer_endpoint(request: Request):
        body = await _body(request)
        return await _call(do_infer, _list(body, "examples"))

    @router.post("/api/check")
    async def check_endpoint(request: Request):
        return await _call(do_check, await _body(request))

    @router.post("/api/ai/suggest")
    async def ai_endpoint(request: Request):
        body = await _body(request)
        name = body.get("name")
        name = name if isinstance(name, str) and name.strip() else None
        return await _call(ai_suggest, _list(body, "examples"), _list(body, "counter_examples"), name)

    @router.post("/api/apply")
    async def apply_endpoint(request: Request):
        body = await _body(request)
        return await _call(do_apply, _op(body), _str(body, "etag"))

    @router.post("/api/pepper/ack")
    async def pepper_ack_endpoint(request: Request):
        body = await _body(request)
        return await _call(pepper_ack, _str(body, "etag"))

    @router.post("/api/lookup")
    async def lookup_endpoint(request: Request):
        body = await _body(request)
        return await _call(do_lookup, _str(body, "type"), _str(body, "value"))

    @router.get("/api/lookups")
    async def lookups_endpoint():
        return await _call(lookups)

    @router.get("/api/history")
    async def history_endpoint():
        versions = await _call(store.history)
        return {"versions": [asdict(v) for v in versions]}

    @router.get("/api/history/{number}/changes")
    async def history_changes_endpoint(number: str):
        # 自己解析，免得框架的驗證錯誤回顯輸入
        if not (number.isascii() and number.isdigit()) or len(number) > 9:
            raise ApiError(404, NO_VERSION)
        return await _call(history_changes, int(number))

    @router.post("/api/revert/preview")
    async def revert_preview_endpoint(request: Request):
        body = await _body(request)
        return await _call(revert_preview, _int(body, "number"))

    @router.post("/api/revert")
    async def revert_endpoint(request: Request):
        body = await _body(request)
        return await _call(revert, _int(body, "number"), _str(body, "etag"))

    return router


async def _http_error(request: Request, exc: StarletteHTTPException):
    """/admin 底下的 404／405 等也回 {"error": 白話}；其他路徑照框架預設。"""
    if not _is_admin_path(request.url.path):
        return await http_exception_handler(request, exc)
    message = {404: NOT_FOUND, 405: NOT_ALLOWED}.get(exc.status_code, FAILED)
    return JSONResponse({"error": message}, status_code=exc.status_code, headers=getattr(exc, "headers", None))


async def _validation_error(request: Request, exc: RequestValidationError):
    """/admin 底下不回顯輸入；其他路徑照框架預設。"""
    if not _is_admin_path(request.url.path):
        return await request_validation_exception_handler(request, exc)
    return JSONResponse({"error": BAD_BODY}, status_code=422)


async def _no_framing(request: Request, call_next):
    """/admin 底下的回應一律不准被別的網頁用框架嵌入（防點擊劫持）。"""
    response = await call_next(request)
    if _is_admin_path(request.url.path):
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    return response


def install(app: FastAPI, watcher: ConfigWatcher, store: ConfigStore, token: str | None = None,
            pepper_watch: PepperWatch | None = None, lookup_log: LookupLog | None = None,
            rate_limit: RateLimit | None = None, supervisor: "SupervisorDeps | None" = None,
            demo_login: "DemoLoginDeps | None" = None) -> None:
    """把 /admin 路由與錯誤處理掛到閘門上。token 是本機以外的來源要用的存取碼；沒給時隨機產生
    （沒有人知道它，所以只有本機能打開）。pepper_watch 有給時才偵測金鑰被換掉；
    lookup_log 有給時才開放查代號（rate_limit 沒給時用每分鐘 30 次）。
    supervisor（admin.supervisor.SupervisorDeps）是主管調閱頁 /admin/archive 的相依；沒給時沒有
    主管存取碼，調閱頁顯示尚未啟用。主管頁是另一個 router，不經過設定畫面的 session 檢查。
    demo_login（admin.demo_login.DemoLoginDeps）是 Demo 模式帳號密碼登入頁 /admin/login 的相依；沒給時
    登入 API 關著。登入頁發的 session 就是設定畫面、調閱頁各自那一份 _Access 發的。"""
    from .demo_login import DemoLoginDeps, demo_login_router
    from .supervisor import SupervisorDeps, supervisor_router

    app.middleware("http")(_no_framing)
    app.add_exception_handler(ApiError, api_error_response)
    app.add_exception_handler(_Login, _login_response)
    app.add_exception_handler(StarletteHTTPException, _http_error)
    app.add_exception_handler(RequestValidationError, _validation_error)
    sup = supervisor or SupervisorDeps()
    admin_access = _Access(token or admin_token({}))
    sup_access = _Access(sup.token) if sup.token else None
    app.include_router(admin_router(watcher, store, admin_access, pepper_watch, lookup_log, rate_limit))
    app.include_router(supervisor_router(watcher, sup, sup_access))
    app.include_router(demo_login_router(watcher, demo_login or DemoLoginDeps(), admin_access, sup_access))
