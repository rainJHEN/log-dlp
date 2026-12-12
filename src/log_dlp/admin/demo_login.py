"""Demo 模式的帳號密碼登入頁（/admin/login）。

- 只在 Demo 模式開（啟動時 DLP_DEMO_LOGIN=1）；平常模式登入 API 回 404 並說明，頁面照樣載入（顯示說明）。
- 和設定畫面、調閱頁共用 admin.enabled、admin.allow_from 與同源檢查（api._base_checks）。
- 兩組帳密寫死在這裡（只為了 Demo）。比對時每一組的帳號、密碼都用固定時間比對，全部比完才決定，
  錯誤一律「帳號或密碼不正確」，不透露是哪個錯。輸入次數有上限（沿用調閱頁登入：每分鐘 10 次）。
- 登入成功換得的 session 就是設定畫面、調閱頁原本的 session（同一個 _Access）：
  工程師只拿設定畫面的（改遮罩規則）；主管只拿調閱頁的（調閱原文）。主管存取碼沒設（調閱頁沒啟用）時
  主管帳號沒有能開的頁面，登入回 409 說明。
- 登出（POST /admin/login/logout）：作廢請求標頭帶的設定畫面／調閱頁 session；不認得的也回成功。
  不需要 Demo 模式（Demo 結束後舊分頁照樣能登出），但一樣過共用的三項檢查。
- GET /admin/login/api 也回閘門頁上方「報名網站／Kibana」的網址（admin.site_url／admin.kibana_url），
  登入頁與分頁列照它換連結；走 Cloudflare 通道時填當天的網址。
- 密碼只放在請求本體，不進任何回應、log、例外訊息。
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field

from fastapi import APIRouter, Depends, Request
from fastapi.responses import FileResponse, JSONResponse

from ..watcher import ConfigWatcher
from .api import NO_CACHE, SESSION_HEADER, STATIC_DIR, ApiError, _Access, _base_checks, _body, _str, client_host
from .supervisor import SESSION_HEADER as ARCHIVE_SESSION_HEADER
from .lookup import RateLimit

DEMO_OFF = "帳號密碼登入只在 Demo 模式提供"
BAD_LOGIN = "帳號或密碼不正確"
TOO_FREQUENT = "嘗試太頻繁，請稍後再試"
ARCHIVE_OFF = "調閱頁沒有啟用（沒設主管存取碼），主管帳號不能登入"

PREFIX = "/admin/login"
LOGIN_PER_MINUTE = 10

# 帳號 → (密碼, 角色, 登入後先到的頁面)
ACCOUNTS = {
    "manager": ("demo123456", "manager", "/admin/archive"),
    "engineer": ("demo123456", "engineer", "/admin"),
}


@dataclass
class DemoLoginDeps:
    """enabled 為假（平常模式）時登入 API 回 404；login_limit 是登入次數上限（成功失敗都算）。"""
    enabled: bool = False
    login_limit: RateLimit = field(default_factory=lambda: RateLimit(per_minute=LOGIN_PER_MINUTE))


def _match(username: str, password: str) -> tuple[str, str, str] | None:
    """(帳號, 角色, 下一頁)；對不上回 None。每一組都比完，不因帳號不對提早跳出。"""
    given_user, given_pass = username.encode("utf-8"), password.encode("utf-8")
    found = None
    for name, (expected, role, next_page) in ACCOUNTS.items():
        user_ok = secrets.compare_digest(given_user, name.encode("utf-8"))
        pass_ok = secrets.compare_digest(given_pass, expected.encode("utf-8"))
        if user_ok and pass_ok:
            found = (name, role, next_page)
    return found


def _error(e: ApiError) -> JSONResponse:
    return JSONResponse({"error": e.message, **e.extra}, status_code=e.status, headers=NO_CACHE)


def demo_login_router(watcher: ConfigWatcher, deps: DemoLoginDeps, admin_access: _Access,
                      sup_access: _Access | None) -> APIRouter:
    """admin_access、sup_access 是設定畫面與調閱頁正在用的同一份 _Access；sup_access 為 None 表示
    主管存取碼沒設（調閱頁沒啟用），主管帳號不能登入（回 409）。
    每個請求先過共用的三項檢查；錯誤也在這裡轉成回應，才能一樣帶 no-cache。"""
    router = APIRouter(prefix=PREFIX)

    @router.get("")
    def page(request: Request, host: str = Depends(client_host)):
        try:
            _base_checks(request, host, watcher.current())
        except ApiError as e:
            return _error(e)
        return FileResponse(STATIC_DIR / "login.html", headers=NO_CACHE)

    @router.get("/api")
    def state(request: Request, host: str = Depends(client_host)):
        try:
            _base_checks(request, host, watcher.current())
        except ApiError as e:
            return _error(e)
        cfg = watcher.current()
        links = {"site": cfg.admin_site_url, "kibana": cfg.admin_kibana_url}
        return JSONResponse({"enabled": deps.enabled, "links": links}, headers=NO_CACHE)

    @router.post("/api")
    async def login(request: Request, host: str = Depends(client_host)):
        try:
            _base_checks(request, host, watcher.current())
            if not deps.enabled:
                raise ApiError(404, DEMO_OFF)
            data = await _body(request)
            username, password = _str(data, "username"), _str(data, "password")
            if not deps.login_limit.allow():
                raise ApiError(429, TOO_FREQUENT)
            found = _match(username, password)
            if found is None:
                raise ApiError(403, BAD_LOGIN)
            name, role, next_page = found
            if role == "manager" and sup_access is None:
                raise ApiError(409, ARCHIVE_OFF)
        except ApiError as e:
            return _error(e)
        manager = role == "manager"
        return JSONResponse({"role": role, "username": name, "next": next_page,
                             "admin_session": None if manager else admin_access.new_session(),
                             "archive_session": sup_access.new_session() if manager else None},
                            headers=NO_CACHE)

    @router.post("/logout")
    def logout(request: Request, host: str = Depends(client_host)):
        try:
            _base_checks(request, host, watcher.current())
        except ApiError as e:
            return _error(e)
        admin_access.revoke(request.headers.get(SESSION_HEADER))
        if sup_access is not None:
            sup_access.revoke(request.headers.get(ARCHIVE_SESSION_HEADER))
        return JSONResponse({"ok": True}, headers=NO_CACHE)

    return router
