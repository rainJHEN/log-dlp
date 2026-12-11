"""主管調閱頁的存取控制：主管存取碼、session、開關（沒有本機例外，與設定畫面 session 互不通用）。"""
import logging

import pytest
from fastapi.testclient import TestClient

from log_dlp.admin import api
from log_dlp.admin import supervisor as sup
from log_dlp.admin.lookup import RateLimit
from log_dlp.admin.store import ConfigStore
from log_dlp.server import create_app
from log_dlp.watcher import ConfigWatcher

BASE = "http://127.0.0.1:8080"
ADMIN_CODE = "admin-access-code-0123456789"
SUP_CODE = "supervisor-code-abcdefghijklmnop"
SUP_HEADER = "X-Archive-Session"
ADMIN_HEADER = "X-Admin-Session"
SOURCE = "builtin:\n  phone: mask_phone\n"
REMOTE = SOURCE + "admin:\n  allow_from: [10.0.0.0/8]\n"


class FakeSink:
    def write(self, docs):
        return []


@pytest.fixture
def make(tmp_path):
    def _make(yaml_text=SOURCE, host="127.0.0.1", token=SUP_CODE, archive_dir="/data/archive", limit=None):
        p = tmp_path / "dlp.yaml"
        p.write_text(yaml_text, encoding="utf-8")
        deps = sup.SupervisorDeps(token=token, archive_dir=archive_dir,
                                  login_limit=limit or RateLimit(per_minute=10))
        app = create_app(ConfigWatcher(p, interval=0), FakeSink(), ConfigStore(p),
                         admin_token=ADMIN_CODE, supervisor=deps)
        app.dependency_overrides[api.client_host] = lambda: host
        return TestClient(app, base_url=BASE)
    return _make


@pytest.fixture
def client_local(make):
    return make()


@pytest.fixture
def client_remote(make):
    return make(REMOTE, host="10.0.0.5")


@pytest.fixture
def client_no_token(make):
    return make(token=None)


@pytest.fixture
def client_admin_off(make):
    return make(SOURCE + "admin:\n  enabled: false\n")


def sup_login(client, code=SUP_CODE):
    return client.post("/admin/archive/api/login", json={"token": code})


def admin_login(client) -> str:
    r = client.get(f"/admin?token={ADMIN_CODE}", follow_redirects=False)
    assert r.status_code == 303
    return r.headers["location"].split("#s=", 1)[1]


def test_local_still_needs_supervisor_session(client_local):
    r = client_local.get("/admin/archive/api/state")
    assert r.status_code == 403 and r.json() == {"error": sup.SUP_NEED_LOGIN}
    r = client_local.get("/admin/archive/api/state", headers={SUP_HEADER: "made-up"})
    assert r.status_code == 403 and r.json() == {"error": sup.SUP_NEED_LOGIN}
    # 頁面本身沒有資料，可以先載入
    page = client_local.get("/admin/archive")
    assert page.status_code == 200 and "text/html" in page.headers["content-type"]
    assert page.headers["X-Frame-Options"] == "DENY"


def test_admin_session_not_accepted(client_remote):
    admin_sid = admin_login(client_remote)
    assert client_remote.get("/admin/api/state", headers={ADMIN_HEADER: admin_sid}).status_code == 200
    for headers in ({SUP_HEADER: admin_sid}, {ADMIN_HEADER: admin_sid}):
        r = client_remote.get("/admin/archive/api/state", headers=headers)
        assert r.status_code == 403 and r.json() == {"error": sup.SUP_NEED_LOGIN}


def test_supervisor_session_not_accepted_by_admin(client_remote):
    r = sup_login(client_remote)
    assert r.status_code == 200
    sid = r.json()["session"]
    assert client_remote.get("/admin/archive/api/state", headers={SUP_HEADER: sid}).status_code == 200
    for headers in ({ADMIN_HEADER: sid}, {SUP_HEADER: sid}):
        assert client_remote.get("/admin/api/state", headers=headers).status_code == 403


def test_login_ok_and_state(client_local):
    r = sup_login(client_local)
    assert r.status_code == 200 and set(r.json()) == {"session"}
    sid = r.json()["session"]
    state = client_local.get("/admin/archive/api/state", headers={SUP_HEADER: sid})
    assert state.status_code == 200
    assert state.json() == {"enabled": True, "message": None, "prefixes": ["ID_", "ARC_"], "recent": [],
                            "audit_pending_es": 0}


def test_state_archive_off(make):
    client = make(archive_dir=None)
    sid = sup_login(client).json()["session"]
    state = client.get("/admin/archive/api/state", headers={SUP_HEADER: sid}).json()
    assert state["enabled"] is False and state["message"] == sup.SUP_ARCHIVE_OFF


def test_login_wrong_and_rate_limited(make):
    now = [0.0]
    client = make(limit=RateLimit(per_minute=10, clock=lambda: now[0]))
    for _ in range(10):
        r = sup_login(client, "wrong-code-wrong-code-wrong")
        assert r.status_code == 403 and r.json() == {"error": sup.SUP_BAD_TOKEN}
    r = sup_login(client, "wrong-code-wrong-code-wrong")
    assert r.status_code == 429 and r.json() == {"error": sup.SUP_TOO_FREQUENT}
    assert sup_login(client).status_code == 429  # 被擋時連正確的也不收
    now[0] = 61.0
    assert sup_login(client).status_code == 200


def test_login_bad_body(client_local):
    assert client_local.post("/admin/archive/api/login", json={}).status_code == 422
    assert client_local.post("/admin/archive/api/login", json={"token": 1}).status_code == 422
    assert client_local.post("/admin/archive/api/login", content="token=x",
                             headers={"Content-Type": "text/plain"}).status_code == 415


def test_no_token_shows_off(client_no_token):
    r = sup_login(client_no_token)
    assert r.status_code == 404 and r.json() == {"error": sup.SUP_OFF}
    r = client_no_token.get("/admin/archive/api/state")
    assert r.status_code == 404 and r.json() == {"error": sup.SUP_OFF}
    assert client_no_token.get("/admin/archive").status_code == 200


def test_default_install_is_off(tmp_path):
    p = tmp_path / "dlp.yaml"
    p.write_text(SOURCE, encoding="utf-8")
    app = create_app(ConfigWatcher(p, interval=0), FakeSink(), ConfigStore(p), admin_token=ADMIN_CODE)
    app.dependency_overrides[api.client_host] = lambda: "127.0.0.1"
    r =TestClient(app, base_url=BASE).post("/admin/archive/api/login", json={"token": SUP_CODE})
    assert r.status_code == 404 and r.json() == {"error": sup.SUP_OFF}


def test_admin_disabled_closes_archive(client_admin_off):
    for r in (client_admin_off.get("/admin/archive"), sup_login(client_admin_off),
              client_admin_off.get("/admin/archive/api/state")):
        assert r.status_code == 404 and r.json() == {"error": api.NOT_FOUND}


def test_not_allowed_source(make):
    client = make(host="10.0.0.5")
    for r in (client.get("/admin/archive"), sup_login(client)):
        assert r.status_code == 403 and r.json() == {"error": api.FORBIDDEN}


def test_cross_origin_rejected(client_local):
    evil = {"Origin": "http://evil"}
    r = client_local.post("/admin/archive/api/login", json={"token": SUP_CODE}, headers=evil)
    assert r.status_code == 403 and r.json() == {"error": api.NOT_FROM_PAGE}
    sid = sup_login(client_local).json()["session"]
    r = client_local.get("/admin/archive/api/state", headers={SUP_HEADER: sid, **evil})
    assert r.status_code == 403 and r.json() == {"error": api.NOT_FROM_PAGE}


def test_token_never_echoed(client_local, caplog):
    caplog.set_level(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="dlp")
    texts = []
    for code in (SUP_CODE, SUP_CODE + "x"):
        r = sup_login(client_local, code)
        texts.append(r.text)
    sid = sup_login(client_local).json()["session"]
    texts.append(client_local.get("/admin/archive/api/state", headers={SUP_HEADER: sid}).text)
    texts.append(client_local.get("/admin/archive").text)
    for text in texts + [caplog.text]:
        assert SUP_CODE not in text


def test_archive_page_revalidates_every_time(client_local):
    r = client_local.get("/admin/archive")
    assert r.status_code == 200 and r.headers.get("cache-control") == "no-cache"
