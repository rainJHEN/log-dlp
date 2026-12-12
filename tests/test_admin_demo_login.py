"""Demo 模式的帳號密碼登入（/admin/login）：開關、兩組寫死的帳密、各拿哪些 session、次數上限、不回顯密碼。"""
import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from log_dlp.admin import api
from log_dlp.admin import demo_login as dl
from log_dlp.admin import supervisor as sup
from log_dlp.admin.lookup import RateLimit
from log_dlp.admin.store import ConfigStore
from log_dlp.server import create_app
from log_dlp.watcher import ConfigWatcher

BASE = "http://127.0.0.1:8080"
ADMIN_CODE = "admin-access-code-0123456789"
SUP_CODE = "supervisor-code-abcdefghijklmnop"
PASSWORD = "demo123456"
SUP_HEADER = "X-Archive-Session"
ADMIN_HEADER = "X-Admin-Session"
SOURCE = "builtin:\n  phone: mask_phone\n"
REMOTE = SOURCE + "admin:\n  allow_from: [10.0.0.0/8]\n"
API = "/admin/login/api"


class FakeSink:
    def write(self, docs):
        return []


@pytest.fixture
def make(tmp_path):
    def _make(yaml_text=REMOTE, host="10.0.0.5", demo=True, token=SUP_CODE):
        p = tmp_path / "dlp.yaml"
        p.write_text(yaml_text, encoding="utf-8")
        deps = sup.SupervisorDeps(token=token, archive_dir="/data/archive")
        app = create_app(ConfigWatcher(p, interval=0), FakeSink(), ConfigStore(p),
                         admin_token=ADMIN_CODE, supervisor=deps, demo_login=demo)
        app.dependency_overrides[api.client_host] = lambda: host
        return TestClient(app, base_url=BASE)
    return _make


def login(client, username, password=PASSWORD):
    return client.post(API, json={"username": username, "password": password})


def test_off_get_and_post(make):
    client = make(demo=False)
    r = client.get(API)
    assert r.status_code == 200 and r.json() == {"enabled": False, "links": {"site": "http://localhost:8000/", "kibana": "http://127.0.0.1:5601/"}}
    r = login(client, "manager")
    assert r.status_code == 404 and r.json() == {"error": dl.DEMO_OFF}


def test_on_get_reports_enabled(make):
    r = make().get(API)
    assert r.status_code == 200 and r.json() == {"enabled": True, "links": {"site": "http://localhost:8000/", "kibana": "http://127.0.0.1:5601/"}}
    assert r.headers["cache-control"] == "no-cache"


def test_get_reports_configured_links(make):
    """閘門頁上方「報名網站／Kibana」的網址照設定檔（走 Cloudflare 通道時填當天的網址）。"""
    yaml_text = REMOTE + ("  site_url: https://site-x.trycloudflare.com/\n"
                          "  kibana_url: https://kb-y.trycloudflare.com/app/dashboards#/view/dlp-demo\n")
    r = make(yaml_text=yaml_text).get(API)
    assert r.json()["links"] == {"site": "https://site-x.trycloudflare.com/",
                                 "kibana": "https://kb-y.trycloudflare.com/app/dashboards#/view/dlp-demo"}


def test_page_served_no_cache(make):
    r = make().get("/admin/login")
    assert r.status_code == 200 and "text/html" in r.headers["content-type"]
    assert r.headers["cache-control"] == "no-cache"
    assert r.headers["x-frame-options"] == "DENY"


def test_manager_gets_only_archive_session(make):
    """主管只能調閱原文：拿調閱頁的 session，不拿設定畫面的（遮罩規則交給工程師）。"""
    client = make()
    r = login(client, "manager")
    assert r.status_code == 200
    assert r.headers["cache-control"] == "no-cache"
    body = r.json()
    assert set(body) == {"role", "username", "next", "admin_session", "archive_session"}
    assert body["role"] == "manager" and body["username"] == "manager" and body["next"] == "/admin/archive"
    assert body["admin_session"] is None
    r = client.get("/admin/archive/api/state", headers={SUP_HEADER: body["archive_session"]})
    assert r.status_code == 200
    r = client.get("/admin/api/state", headers={ADMIN_HEADER: body["archive_session"]})
    assert r.status_code == 403  # 調閱頁的 session 打不開設定畫面


def test_engineer_only_admin_session(make):
    client = make()
    r = login(client, "engineer")
    assert r.status_code == 200
    body = r.json()
    assert body["role"] == "engineer" and body["username"] == "engineer" and body["next"] == "/admin"
    assert body["archive_session"] is None
    assert client.get("/admin/api/state", headers={ADMIN_HEADER: body["admin_session"]}).status_code == 200


def test_engineer_session_cannot_open_archive_api(make):
    client = make()
    sid = login(client, "engineer").json()["admin_session"]
    for headers in ({SUP_HEADER: sid}, {ADMIN_HEADER: sid}):
        r = client.get("/admin/archive/api/state", headers=headers)
        assert r.status_code == 403 and r.json() == {"error": sup.SUP_NEED_LOGIN}


def test_access_code_flow_unchanged(make):
    client = make()
    r = client.get(f"/admin?token={ADMIN_CODE}", follow_redirects=False)
    assert r.status_code == 303
    sid = r.headers["location"].split("#s=", 1)[1]
    assert client.get("/admin/api/state", headers={ADMIN_HEADER: sid}).status_code == 200
    r = client.post("/admin/archive/api/login", json={"token": SUP_CODE})
    assert r.status_code == 200
    assert client.get("/admin/archive/api/state", headers={SUP_HEADER: r.json()["session"]}).status_code == 200


@pytest.mark.parametrize("username,password", [
    ("manager", "wrong"),
    ("nobody", PASSWORD),
    ("Manager", PASSWORD),
    (" manager", PASSWORD),
    ("", ""),
])
def test_wrong_credentials_same_message(make, username, password):
    r = login(make(), username, password)
    assert r.status_code == 403 and r.json() == {"error": dl.BAD_LOGIN}
    assert r.headers["cache-control"] == "no-cache"


def test_rate_limited(tmp_path):
    p = tmp_path / "dlp.yaml"
    p.write_text(REMOTE, encoding="utf-8")
    app = FastAPI()
    api.install(app, ConfigWatcher(p, interval=0), ConfigStore(p), ADMIN_CODE,
                supervisor=sup.SupervisorDeps(token=SUP_CODE),
                demo_login=dl.DemoLoginDeps(enabled=True, login_limit=RateLimit(per_minute=2)))
    app.dependency_overrides[api.client_host] = lambda: "10.0.0.5"
    client = TestClient(app, base_url=BASE)
    assert login(client, "manager", "wrong").status_code == 403
    assert login(client, "manager").status_code == 200
    r = login(client, "manager")
    assert r.status_code == 429 and r.json() == {"error": "嘗試太頻繁，請稍後再試"}


def test_default_rate_limit_is_ten_per_minute():
    assert dl.LOGIN_PER_MINUTE == 10
    assert dl.DemoLoginDeps().login_limit.per_minute == 10
    assert dl.DemoLoginDeps().enabled is False
    # 每個 DemoLoginDeps 各自計數
    assert dl.DemoLoginDeps().login_limit is not dl.DemoLoginDeps().login_limit


def test_manager_without_supervisor_token(make):
    """主管存取碼沒設＝調閱頁沒啟用：主管帳號沒有能開的頁面，登入直接說明，不退而給設定畫面。"""
    r = login(make(token=None), "manager")
    assert r.status_code == 409 and r.json() == {"error": dl.ARCHIVE_OFF}
    assert login(make(token=None), "engineer").status_code == 200


LOGOUT = "/admin/login/logout"


def test_logout_revokes_engineer_session(make):
    client = make()
    sid = login(client, "engineer").json()["admin_session"]
    assert client.get("/admin/api/state", headers={ADMIN_HEADER: sid}).status_code == 200
    r = client.post(LOGOUT, headers={ADMIN_HEADER: sid})
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert r.headers["cache-control"] == "no-cache"
    assert client.get("/admin/api/state", headers={ADMIN_HEADER: sid}).status_code == 403


def test_logout_revokes_manager_session(make):
    client = make()
    sid = login(client, "manager").json()["archive_session"]
    assert client.post(LOGOUT, headers={SUP_HEADER: sid}).status_code == 200
    r = client.get("/admin/archive/api/state", headers={SUP_HEADER: sid})
    assert r.status_code == 403 and r.json() == {"error": sup.SUP_NEED_LOGIN}


def test_logout_only_revokes_given_session(make):
    client = make()
    mine = login(client, "engineer").json()["admin_session"]
    other = login(client, "engineer").json()["admin_session"]
    client.post(LOGOUT, headers={ADMIN_HEADER: mine})
    assert client.get("/admin/api/state", headers={ADMIN_HEADER: other}).status_code == 200


@pytest.mark.parametrize("headers", [{}, {ADMIN_HEADER: "made-up"}, {SUP_HEADER: "made-up"}])
def test_logout_unknown_or_missing_session_ok(make, headers):
    """不認得的 session 也回成功：登出不透露 session 有沒有效；按兩次登出也不會出錯。"""
    r = make().post(LOGOUT, headers=headers)
    assert r.status_code == 200 and r.json() == {"ok": True}


def test_logout_works_after_demo_mode_off(make):
    """Demo 模式關了，舊分頁按登出照樣成功（只作廢 session，不需要 Demo 模式）。"""
    assert make(demo=False).post(LOGOUT, headers={ADMIN_HEADER: "x"}).status_code == 200


def test_logout_checks_source_and_origin(make):
    r = make(host="192.168.1.5").post(LOGOUT, headers={ADMIN_HEADER: "x"})
    assert r.status_code == 403
    r = make().post(LOGOUT, headers={ADMIN_HEADER: "x", "Origin": "http://evil.example"})
    assert r.status_code == 403


def test_password_never_echoed(make, caplog):
    caplog.set_level(logging.DEBUG)
    client = make()
    responses = [login(client, "manager"), login(client, "engineer"), login(client, "manager", "demo123456x"),
                 login(client, "nobody")]
    assert [r.status_code for r in responses] == [200, 200, 403, 403]
    for r in responses:
        assert PASSWORD not in r.text
    assert PASSWORD not in caplog.text


def test_admin_disabled_and_cross_origin(make):
    r = login(make(SOURCE + "admin:\n  enabled: false\n"), "manager")
    assert r.status_code == 404
    client = make()
    r = client.post(API, json={"username": "manager", "password": PASSWORD},
                    headers={"Origin": "http://evil.example"})
    assert r.status_code == 403 and r.json() == {"error": api.NOT_FROM_PAGE}


def test_not_allowed_source(make):
    r = login(make(SOURCE, host="10.0.0.5"), "manager")
    assert r.status_code == 403 and r.json() == {"error": api.FORBIDDEN}


def test_body_not_strings(make):
    r = make().post(API, json={"username": 1, "password": []})
    assert r.status_code == 422 and r.json() == {"error": api.BAD_BODY}
