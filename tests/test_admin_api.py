import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from log_dlp.admin import api
from log_dlp.admin.ai import MSG_DISABLED, MSG_UNREACHABLE
from log_dlp.admin.demo_login import BAD_LOGIN
from log_dlp.admin.store import UNWRITABLE, ConfigStore, StoreUnavailable
from log_dlp.server import create_app
from log_dlp.watcher import ConfigWatcher

NHI_PATTERN = "(?<![A-Za-z0-9])[0-9]{4} [0-9]{4} [0-9]{4}(?![A-Za-z0-9])"
NHI = {"op": "add_custom", "name": "健保卡號", "pattern": NHI_PATTERN, "action": "keep_ends",
       "front": 2, "back": 2, "description": "12 位數字，每 4 位用空白隔開",
       "examples": ["0000 1234 5678"], "counter_examples": ["2026 10 23"]}
PASTED = "2026-10-23 INFO 病患 王小明 健保卡 0000 1234 5678 已掛號 PASTEDCANARY"
BASE = "http://127.0.0.1:8080"
JSON = {"Content-Type": "application/json"}
FORBIDDEN = "只允許從閘門所在的電腦打開設定畫面；要開放給其他電腦，請在設定檔的 admin.allow_from 加入位址"
SOURCE = """# 閘門設定（人工寫的註解）
builtin:
  phone: mask_phone   # 手機
"""


CODE = "test-access-code-0123456789"


class FakeSink:
    def __init__(self): self.calls, self.docs = 0, []
    def write(self, docs):
        self.calls += 1
        self.docs.extend(docs)
        return []


@pytest.fixture
def make(tmp_path):
    def _make(yaml_text=SOURCE, host="127.0.0.1", token=CODE):
        p = tmp_path / "dlp.yaml"
        p.write_text(yaml_text, encoding="utf-8")
        sink, store = FakeSink(), ConfigStore(p)
        app = create_app(ConfigWatcher(p, interval=0), sink, store, admin_token=token)
        app.dependency_overrides[api.client_host] = lambda: host
        client = TestClient(app, base_url=BASE)
        client.sink, client.store, client.path = sink, store, p
        return client
    return _make


def debug_logs(caplog):
    caplog.set_level(logging.DEBUG)
    caplog.set_level(logging.DEBUG, logger="dlp")


def etag(client):
    return client.get("/admin/api/state").json()["etag"]


def apply(client, op, tag=None):
    return client.post("/admin/api/apply", json={"op": op, "etag": tag or etag(client)})


def labels(state, tab="mask"):
    return [row["label"] for row in state[tab]]


# ---- 存取限制 ------------------------------------------------------------------

def test_local_only_default(make):
    r = make(host="10.0.0.5").get("/admin/api/state")
    assert r.status_code == 403 and r.json() == {"error": FORBIDDEN}
    assert make(host="10.0.0.5").get("/admin").status_code == 403
    assert make(host="127.0.0.1").get("/admin/api/state").status_code == 200
    assert make(host="::1").get("/admin/api/state").status_code == 200
    opened = SOURCE + "admin:\n  allow_from: [10.0.0.0/8]\n"
    client = make(opened, host="10.0.0.5")
    assert client.get("/admin/api/state").status_code == 403  # 允許的來源仍要先用存取碼打開
    sid = login(client)
    assert client.get("/admin/api/state", headers={HEADER: sid}).status_code == 200
    assert make(opened, host="192.168.1.2").get("/admin/api/state").status_code == 403


def test_non_ip_client_rejected(make):
    assert make(host="testclient").get("/admin/api/state").status_code == 403
    assert make(host="").get("/admin/api/state").status_code == 403


def test_disabled_404(make):
    client = make(SOURCE + "admin:\n  enabled: false\n")
    for path in ("/admin", "/admin/api/state", "/admin/api/history"):
        assert client.get(path).status_code == 404
    assert client.post("/admin/api/trial", json={"text": "x"}).status_code == 404
    assert client.post("/scan", json={"text": "A123456789"}).status_code == 200


def test_detection_endpoints_unaffected(make):
    client = make(host="10.0.0.5")
    assert client.post("/scan", json={"text": "A123456789"}).status_code == 200
    assert client.get("/healthz").status_code == 200
    assert client.get("/stats").status_code == 200
    assert client.post("/ingest", json=[{"log": "x"}]).status_code == 200


def test_client_host_reads_connection_address():
    class Req:
        client = type("C", (), {"host": "10.1.2.3"})()
    assert api.client_host(Req()) == "10.1.2.3"
    Req.client = None
    assert api.client_host(Req()) == ""


# ---- 一次性存取碼：本機以外的允許來源要先用閘門印出的網址打開 ----------------------

GATEWAY = SOURCE + "admin:\n  allow_from: [127.0.0.1, '::1', 172.19.0.1]\n"
PHONE_REPORT = {"op": "set_builtin", "type": "phone", "action": "report"}
HEADER = "X-Admin-Session"


def login(client) -> str:
    """打開帶存取碼的網址，從導回的網址片段（#s=…）取出 session id。"""
    r = client.get(f"/admin?token={CODE}", follow_redirects=False)
    assert r.status_code == 303
    location = r.headers["location"]
    assert location.startswith("/admin#s=")
    return location.split("#s=", 1)[1]


def test_allowed_remote_api_needs_session(make):
    client = make(GATEWAY, host="172.19.0.1")
    before = client.path.read_text(encoding="utf-8")
    for path in ("/admin/api/state", "/admin/api/history"):
        r = client.get(path)
        assert r.status_code == 403 and r.json() == {"error": api.NEED_CODE}, path
    r = client.post("/admin/api/apply", json={"op": PHONE_REPORT, "etag": "x"})
    assert r.status_code == 403 and r.json() == {"error": api.NEED_CODE}
    assert client.path.read_text(encoding="utf-8") == before
    assert "docker compose logs processor" in api.NEED_CODE
    # 頁面與靜態檔沒有資料，不帶 session 也能載入（畫面再顯示要用印出的網址打開）
    assert client.get("/admin").status_code == 200
    assert client.get("/admin/static/admin.js").status_code == 200


def test_wrong_code_rejected(make):
    client = make(GATEWAY, host="172.19.0.1")
    for query in ("token=wrong", "token=", f"token={CODE}x", f"token={CODE[:-1]}"):
        r = client.get(f"/admin?{query}", follow_redirects=False)
        assert r.status_code == 403 and r.json() == {"error": api.NEED_CODE}, query
        assert "location" not in r.headers


def test_right_code_redirects_with_session_in_fragment(make):
    client = make(GATEWAY, host="172.19.0.1")
    r = client.get(f"/admin?token={CODE}", follow_redirects=False)
    assert r.status_code == 303 and "set-cookie" not in r.headers  # 不用 cookie：同一台電腦別的埠的網站也收得到
    sid = r.headers["location"].split("#s=", 1)[1]
    assert sid and CODE not in sid and len(sid) >= 32
    assert not client.cookies
    assert client.get("/admin/api/state", headers={HEADER: sid}).status_code == 200
    r = client.post("/admin/api/apply", json={"op": PHONE_REPORT, "etag": etag_with(client, sid)},
                    headers={HEADER: sid})
    assert r.status_code == 200
    assert client.get("/admin/api/state").status_code == 403  # 每個 API 請求都要帶


def etag_with(client, sid):
    return client.get("/admin/api/state", headers={HEADER: sid}).json()["etag"]


def test_unknown_session_rejected(make):
    client = make(GATEWAY, host="172.19.0.1")
    sid = login(client)
    for value in (CODE, "guess", "", sid + "x", sid[:-1]):
        assert client.get("/admin/api/state", headers={HEADER: value}).status_code == 403, value
    other = make(GATEWAY, host="172.19.0.1", token="another-code-0123456789abcdef")  # 閘門重開：舊 session 失效
    assert other.get("/admin/api/state", headers={HEADER: sid}).status_code == 403
    assert other.get(f"/admin?token={CODE}", follow_redirects=False).status_code == 403


def test_sessions_are_capped(make):
    client = make(GATEWAY, host="172.19.0.1")
    first = login(client)
    later = [login(client) for _ in range(api.MAX_SESSIONS)]
    assert client.get("/admin/api/state", headers={HEADER: first}).status_code == 403  # 最舊的被擠掉
    assert client.get("/admin/api/state", headers={HEADER: later[-1]}).status_code == 200
    assert client.get("/admin/api/state", headers={HEADER: later[0]}).status_code == 200


def test_cors_preflight_not_allowed(make):
    client = make(GATEWAY, host="172.19.0.1")
    r = client.options("/admin/api/state", headers={"Origin": "http://127.0.0.1:8000",
                                                    "Access-Control-Request-Method": "GET",
                                                    "Access-Control-Request-Headers": "x-admin-session"})
    assert r.status_code in (403, 405) and "access-control-allow-origin" not in r.headers


def test_loopback_needs_no_code(make):
    for host in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
        client = make(GATEWAY, host=host)
        assert client.get("/admin").status_code == 200, host
        assert client.get("/admin/api/state").status_code == 200, host
    client = make(GATEWAY, host="127.0.0.1")
    r = client.get("/admin?token=old-code-from-last-start", follow_redirects=False)  # 本機用舊網址也打得開
    assert r.status_code == 303 and r.headers["location"] == "/admin"


def test_code_never_in_responses(make):
    client = make(GATEWAY, host="172.19.0.1")
    sid = login(client)
    texts = [client.get(f"/admin?token={CODE}").text]
    for path in ("/admin/api/state", "/admin/api/history", "/healthz", "/stats", "/admin/static/admin.js"):
        texts.append(client.get(path, headers={HEADER: sid}).text)
    texts.append(client.post("/admin/api/trial", json={"text": "A123456789"}, headers={HEADER: sid}).text)
    assert all(CODE not in t for t in texts)


def test_admin_token_from_env_or_random(caplog):
    long_code = "my-fixed-code-0123456789abcdef"
    assert api.admin_token({"DLP_ADMIN_TOKEN": long_code}) == long_code
    first, second = api.admin_token({}), api.admin_token({"DLP_ADMIN_TOKEN": "  "})
    assert len(first) >= 32 and len(second) >= 32 and first != second
    caplog.set_level(logging.DEBUG, logger="dlp")
    short = api.admin_token({"DLP_ADMIN_TOKEN": "short-code"})  # 少於 24 字不採用
    assert short != "short-code" and len(short) >= 32
    assert "DLP_ADMIN_TOKEN" in caplog.text and "short-code" not in caplog.text


def test_access_log_hides_admin_query():
    for path in (f"/admin?x=1&token={CODE}&y=2", f"/admin?%74oken={CODE}", f"/admin/static/admin.js?{CODE}"):
        record = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
                                   ("172.19.0.1:5000", "GET", path, "1.1", 303), None)
        assert api.HideAccessCode().filter(record) is True
        line = record.getMessage()
        assert CODE not in line and "?***" in line, path
    record = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
                               ("1.2.3.4:5", "POST", "/scan?debug=1", "1.1", 200), None)
    api.HideAccessCode().filter(record)
    assert "/scan?debug=1" in record.getMessage()


# ---- 跨站請求與 DNS rebinding ---------------------------------------------------

NOT_FROM_PAGE = "這個請求不是從設定畫面送出的，已拒絕"
PHONE_OFF = {"op": {"op": "set_builtin", "type": "phone", "action": "report"}}


def test_post_requires_json_content_type(make):
    client = make()
    before = client.path.read_text(encoding="utf-8")
    body = json.dumps({**PHONE_OFF, "etag": etag(client)})
    for ctype in ("text/plain", "application/x-www-form-urlencoded", None):
        headers = {"Content-Type": ctype} if ctype else {}
        r = client.post("/admin/api/apply", content=body.encode(), headers=headers)
        assert r.status_code == 415 and r.json()["error"], ctype
    assert client.path.read_text(encoding="utf-8") == before
    r = client.post("/admin/api/apply", content=body.encode(),
                    headers={"Content-Type": "application/json; charset=utf-8"})
    assert r.status_code == 200


def test_foreign_origin_rejected(make):
    client = make()
    before = client.path.read_text(encoding="utf-8")
    for headers in ({"Origin": "http://evil.example"}, {"Origin": "http://127.0.0.1:9999"},
                    {"Origin": "https://127.0.0.1:8080"}, {"Origin": "null"}, {"Sec-Fetch-Site": "cross-site"}):
        r = client.post("/admin/api/apply", json={**PHONE_OFF, "etag": etag(client)}, headers=headers)
        assert r.status_code == 403 and r.json() == {"error": NOT_FROM_PAGE}, headers
        assert client.post("/admin/api/check", json=NHI, headers=headers).status_code == 403
    assert client.path.read_text(encoding="utf-8") == before
    r = client.post("/admin/api/apply", json={**PHONE_OFF, "etag": etag(client)},
                    headers={"Origin": BASE, "Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 200


# ---- 放在反向代理（Cloudflare 通道等）後面：來源在 admin.trusted_proxies 裡才相信 X-Forwarded-Proto ----

PROXY_YAML = SOURCE + "admin:\n  allow_from: [127.0.0.1, 172.19.0.1]\n  host_names: [demo.trycloudflare.com]\n  trusted_proxies: [172.19.0.1]\n"
TUNNEL = {"Host": "demo.trycloudflare.com", "X-Forwarded-Proto": "https", "Origin": "https://demo.trycloudflare.com"}


def _tunnel_login(client):
    """非本機來源要存取碼：照通道的樣子打開帶存取碼的網址，拿 session。"""
    r = client.get(f"/admin?token={CODE}", follow_redirects=False,
                   headers={"Host": "demo.trycloudflare.com", "X-Forwarded-Proto": "https"})
    assert r.status_code == 303, r.text
    return {"X-Admin-Session": r.headers["location"].split("#s=", 1)[1]}


def test_trusted_proxy_forwarded_proto_accepted(make):
    client = make(PROXY_YAML, host="172.19.0.1")
    h = {**TUNNEL, **_tunnel_login(client)}
    assert client.get("/admin/api/state", headers=h).status_code == 200
    assert client.post("/admin/api/check", json=NHI, headers=h).status_code == 200


def test_forwarded_proto_ignored_from_untrusted_source(make):
    client = make(PROXY_YAML.replace("trusted_proxies: [172.19.0.1]", "trusted_proxies: []"), host="172.19.0.1")
    h = {**TUNNEL, **_tunnel_login(client)}
    r = client.post("/admin/api/check", json=NHI, headers=h)
    assert r.status_code == 403 and r.json() == {"error": NOT_FROM_PAGE}


@pytest.mark.parametrize("value", ["HTTPS ", " https", "gopher", "", "https,http"])
def test_forwarded_proto_odd_values(make, value):
    client = make(PROXY_YAML, host="172.19.0.1")
    h = {**TUNNEL, "X-Forwarded-Proto": value, **_tunnel_login(client)}
    expected = 200 if value.strip().lower() == "https" else 403
    assert client.post("/admin/api/check", json=NHI, headers=h).status_code == expected, value


def test_trusted_proxy_covers_demo_login(make, tmp_path):
    """Demo 登入 API 走同一個 _base_checks：透過信任的代理送 https Origin，得到的是「帳密不對」而不是「不是從畫面送出」。"""
    p = tmp_path / "proxy.yaml"
    p.write_text(PROXY_YAML, encoding="utf-8")
    app = create_app(ConfigWatcher(p, interval=0), FakeSink(), ConfigStore(p), admin_token=CODE, demo_login=True)
    app.dependency_overrides[api.client_host] = lambda: "172.19.0.1"
    client = TestClient(app, base_url=BASE)
    r = client.post("/admin/login/api", json={"username": "manager", "password": "wrong"}, headers=TUNNEL)
    assert r.status_code == 403 and r.json() == {"error": BAD_LOGIN}, r.text   # 通過了來源與同源檢查，只是帳密錯
    r = client.post("/admin/login/api", json={"username": "manager", "password": "wrong"},
                    headers={**TUNNEL, "X-Forwarded-Proto": "http"})
    assert r.status_code == 403 and r.json() == {"error": NOT_FROM_PAGE}


LOOPBACK_PROXY_YAML = SOURCE + "admin:\n  host_names: [demo.trycloudflare.com]\n  trusted_proxies: [127.0.0.1]\n"


def test_loopback_listed_as_trusted_proxy_is_not_local(make):
    """代理和閘門同一台、轉到 127.0.0.1：把 127.0.0.1 列進 trusted_proxies 後，從它來的連線不再算「本機」，一樣要存取碼。"""
    client = make(LOOPBACK_PROXY_YAML, host="127.0.0.1")
    tunnel = {"Host": "demo.trycloudflare.com", "X-Forwarded-Proto": "https"}
    r = client.get("/admin/api/state", headers=tunnel)
    assert r.status_code == 403 and r.json() == {"error": api.NEED_CODE}
    r = client.get("/admin?token=wrong", follow_redirects=False, headers=tunnel)
    assert r.status_code == 403 and r.json() == {"error": api.NEED_CODE}   # 本機原本會放行舊網址，現在不行
    r = client.get(f"/admin?token={CODE}", follow_redirects=False, headers=tunnel)
    sid = r.headers["location"].split("#s=", 1)[1]
    assert client.get("/admin/api/state", headers={**tunnel, "X-Admin-Session": sid}).status_code == 200


def test_forwarded_proto_ignored_when_source_not_in_nonempty_list(make):
    client = make(PROXY_YAML.replace("trusted_proxies: [172.19.0.1]", "trusted_proxies: [10.0.0.1]"), host="172.19.0.1")
    h = {**TUNNEL, **_tunnel_login(client)}
    r = client.post("/admin/api/check", json=NHI, headers=h)
    assert r.status_code == 403 and r.json() == {"error": NOT_FROM_PAGE}


def test_rebinding_host_rejected(make):
    client = make()
    for host in ("evil.example:8080", "evil.example", "127.0.0.1.evil.example", ""):
        r = client.get("/admin/api/state", headers={"Host": host})
        assert r.status_code == 403 and r.json() == {"error": NOT_FROM_PAGE}, host
        assert client.get("/admin", headers={"Host": host}).status_code == 403
    for host in ("localhost:8080", "LOCALHOST", "127.0.0.1", "[::1]:8080", "10.0.0.1:80"):
        assert client.get("/admin", headers={"Host": host}).status_code == 200, host
    assert client.post("/scan", json={"text": "x"}, headers={"Host": "evil.example"}).status_code == 200


def test_configured_host_name_accepted(make):
    client = make("admin:\n  host_names: [processor]\n")
    for host in ("processor:8080", "processor", "PROCESSOR:8080"):
        assert client.get("/admin", headers={"Host": host}).status_code == 200, host
    for host in ("evil.example", "processor.evil.example", "evil.processor:8080"):
        r = client.get("/admin/api/state", headers={"Host": host})
        assert r.status_code == 403 and r.json() == {"error": NOT_FROM_PAGE}, host
        assert client.get("/admin", headers={"Host": host}).status_code == 403, host
    for host in ("localhost:8080", "127.0.0.1"):  # 既有規則不變
        assert client.get("/admin", headers={"Host": host}).status_code == 200, host


def test_host_name_not_configured_rejected(make):
    client = make()
    r = client.get("/admin/api/state", headers={"Host": "processor:8080"})
    assert r.status_code == 403 and r.json() == {"error": NOT_FROM_PAGE}
    assert client.get("/admin", headers={"Host": "processor:8080"}).status_code == 403


def test_admin_errors_are_plain(make):
    client = make()
    for method, path, status in (("GET", "/admin/api/history/abc/changes", 404),
                                 ("GET", "/admin/api/history/-1/changes", 404),
                                 ("GET", "/admin/api/nope", 404),
                                 ("GET", "/admin/api/apply", 405),
                                 ("DELETE", "/admin/api/state", 405)):
        r = client.request(method, path)
        assert r.status_code == status and set(r.json()) == {"error"}, path
        assert "abc" not in r.text and "detail" not in r.text
    assert client.get("/nope").json() == {"detail": "Not Found"}  # 其他路徑照舊


# ---- 頁面 ----------------------------------------------------------------------

def test_admin_page_and_static(make):
    client = make()
    r = client.get("/admin")
    assert r.status_code == 200 and "Log DLP 設定" in r.text and r.headers["content-type"].startswith("text/html")
    assert client.get("/admin/static/index.html").status_code == 200
    assert client.get("/admin/static/nope.js").status_code == 404
    assert client.get("/admin/static/..%2Fapi.py").status_code == 404


# ---- 讀設定 --------------------------------------------------------------------

def test_state_shape(make, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    s = make().get("/admin/api/state").json()
    assert set(s) >= {"etag", "version", "ai_enabled", "mask", "not_mask"}
    assert s["version"] is None and s["ai_enabled"] is False
    assert "手機" in labels(s) and s["mask"][0]["before"] == "A123456789"


# ---- 存檔 ----------------------------------------------------------------------

def test_apply_then_scan(make):
    client = make()
    r = apply(client, NHI)
    assert r.status_code == 200, r.text
    state = r.json()
    assert "健保卡號" in labels(state) and state["version"]["number"] == 2
    scanned = client.post("/scan", json={"text": "病患 健保卡 0000 1234 5678 已掛號"}).json()
    assert "00** **** **78" in scanned["redacted"]
    versions = client.get("/admin/api/history").json()["versions"]
    assert [v["source"] for v in versions] == ["admin", "initial"]
    assert versions[0]["summary"].startswith("新增要遮：健保卡號")
    assert "# 閘門設定（人工寫的註解）" in client.path.read_text(encoding="utf-8")


def test_apply_conflict_409(make):
    client = make()
    stale = etag(client)
    assert apply(client, NHI, stale).status_code == 200
    r = apply(client, {**NHI, "name": "另一條"}, stale)
    assert r.status_code == 409 and r.json()["error"] == "設定剛被改過，請重新整理再改"


def test_apply_invalid_pattern_422(make):
    client = make()
    before = client.path.read_text(encoding="utf-8")
    r = apply(client, {**NHI, "pattern": "(a+)+$", "examples": [], "counter_examples": []})
    assert r.status_code == 422
    assert "太複雜" in " ".join(r.json()["problems"]) and r.json()["error"]
    assert client.path.read_text(encoding="utf-8") == before


def test_apply_examples_must_pass(make):
    client = make()
    r = apply(client, {**NHI, "counter_examples": ["1111 2222 3333"]})
    assert r.status_code == 422
    body = r.json()
    assert body["problems"] and any(not row["ok"] for row in body["rows"])
    assert client.get("/admin/api/history").json()["versions"] == []


def test_apply_bad_op_422(make):
    client = make()
    r = apply(client, {"op": "nope"})
    assert r.status_code == 422 and r.json() == {"error": "不支援這種改動，請重新整理再試"}
    assert client.post("/admin/api/apply", json={"op": NHI}).status_code == 422  # 缺 etag


def test_store_unavailable_503(make, monkeypatch):
    client = make()
    def unwritable(*a, **k): raise StoreUnavailable(UNWRITABLE)
    monkeypatch.setattr(client.store, "save", unwritable)
    r = apply(client, {"op": "set_builtin", "type": "phone", "action": "mask"})
    assert r.status_code == 503 and r.json() == {"error": UNWRITABLE}
    assert client.post("/scan", json={"text": "0912-345-678"}).json()["redacted"] == "09**-***-678"


# ---- 試跑 ----------------------------------------------------------------------

def test_trial_no_side_effects(make, caplog):
    debug_logs(caplog)
    client = make()
    assert apply(client, {"op": "set_builtin", "type": "phone", "action": "mask"}).status_code == 200
    processed = client.get("/stats").json()["processed"]
    r = client.post("/admin/api/trial", json={"text": PASTED})
    assert r.status_code == 200 and r.json()["redacted"] == PASTED and r.json()["marks"] == []
    r = client.post("/admin/api/trial", json={"text": PASTED, "op": NHI})
    body = r.json()
    assert "00** **** **78" in body["redacted"] and body["marks"][0]["label"] == "健保卡號"
    client.post("/admin/api/release-options", json={"text": PASTED, "start": 28, "end": 30})
    assert client.get("/stats").json()["processed"] == processed and client.sink.calls == 0
    assert "PASTEDCANARY" not in caplog.text and "王小明" not in caplog.text
    stored = [client.path, *client.path.parent.joinpath("history").iterdir()]
    assert all("PASTEDCANARY" not in f.read_text(encoding="utf-8") for f in stored)
    assert "健保卡號" not in labels(client.get("/admin/api/state").json())  # op 沒有存


def test_trial_op_errors(make):
    client = make()
    r = client.post("/admin/api/trial", json={"text": "x", "op": {"op": "nope"}})
    assert r.status_code == 422 and r.json()["error"]
    r = client.post("/admin/api/trial", json={"text": "x", "op": {**NHI, "pattern": "(a+)+$"}})
    assert r.status_code == 422 and "太複雜" in " ".join(r.json()["problems"])


def test_release_options(make):
    client = make()
    text = "訂單 A123456789 已出貨"
    r = client.post("/admin/api/release-options", json={"text": text, "start": 3, "end": 13})
    assert r.status_code == 200
    assert {"kind": "hint", "word": "訂單"} in r.json()["options"]
    assert client.post("/admin/api/release-options", json={"text": text, "start": "3", "end": 13}).status_code == 422


# ---- 推規則、檢查、AI ------------------------------------------------------------

def test_infer(make):
    client = make()
    r = client.post("/admin/api/infer", json={"examples": ["0000 1234 5678", "1111 2222 3333"]})
    assert r.status_code == 200 and r.json()["description"] == "12 位數字，每 4 位用空白隔開"
    r = client.post("/admin/api/infer", json={"examples": ["０９１２ ３４５ ６７８"]})
    assert r.status_code == 422 and r.json() == {"error": "這個格式程式推不出來，可以交給 AI 或用進階自己寫"}


def test_check(make):
    client = make()
    body = {k: v for k, v in NHI.items() if k != "op"}
    r = client.post("/admin/api/check", json=body)
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True and r.json()["problems"] == []
    assert [row["ok"] for row in r.json()["rows"]] == [True, True]
    bad = client.post("/admin/api/check", json={**body, "counter_examples": ["1111 2222 3333"]}).json()
    assert bad["ok"] is False and bad["problems"] and bad["rows"][1]["ok"] is False
    slow = client.post("/admin/api/check", json={**body, "pattern": "(a+)+$"}).json()
    assert slow["ok"] is False and "太複雜" in " ".join(slow["problems"])
    assert client.get("/admin/api/history").json()["versions"] == []  # 只檢查不存


def test_check_update_existing_rule(make):
    client = make()
    assert apply(client, NHI).status_code == 200
    body = {k: v for k, v in NHI.items() if k != "op"}
    r = client.post("/admin/api/check", json={**body, "old_name": "健保卡號"})
    assert r.status_code == 200 and r.json()["ok"] is True
    r = client.post("/admin/api/check", json=body)  # 同名新增
    assert r.status_code == 422 and r.json()["error"] == "已經有同名的規則，請換一個名稱"


def test_ai_disabled_state(make, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    client = make()
    assert client.get("/admin/api/state").json()["ai_enabled"] is False
    r = client.post("/admin/api/ai/suggest", json={"examples": ["0000 1234 5678"], "counter_examples": []})
    assert r.status_code == 503 and r.json() == {"error": MSG_DISABLED}


def test_ai_error_never_leaks_key(make, monkeypatch, caplog):
    debug_logs(caplog)
    key = "AIzaFAKEKEY1234567890"
    monkeypatch.setenv("GEMINI_API_KEY", key)
    real = api.suggest
    def offline(*a, **k):
        def urlopen(req, timeout=None): raise OSError(key)
        return real(*a, **k, urlopen=urlopen)
    monkeypatch.setattr(api, "suggest", offline)
    client = make()
    state = client.get("/admin/api/state")
    assert state.json()["ai_enabled"] is True and key not in state.text
    r = client.post("/admin/api/ai/suggest", json={"examples": ["0000 1234 5678"], "counter_examples": [],
                                                    "name": "健保卡號"})
    assert r.status_code == 503 and r.json() == {"error": MSG_UNREACHABLE}
    assert key not in r.text and key not in caplog.text


def test_ai_suggest_ok(make, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    monkeypatch.setattr(api, "suggest", lambda ex, cex, name: api.AiSuggestion("健保卡號", NHI_PATTERN, "說明"))
    r = make().post("/admin/api/ai/suggest", json={"examples": ["0000 1234 5678"]})
    assert r.status_code == 200 and r.json() == {"name": "健保卡號", "pattern": NHI_PATTERN, "description": "說明"}


# ---- 限制 ----------------------------------------------------------------------

def test_limits(make):
    client = make()
    # 10 萬字的貼上內容本體就超過 64 KB：先被本體上限擋下
    r = client.post("/admin/api/trial", json={"text": "0" * 100_000})
    assert r.status_code == 413 and r.json()["error"]
    r = client.post("/admin/api/trial", json={"text": "0" * 10_001})
    assert r.status_code == 422 and "10,000" in r.json()["error"]
    assert client.post("/admin/api/trial", json={"text": "0" * 10_000}).status_code == 200
    many = [f"{i:04d} 1234 5678" for i in range(500)]
    for path, body in (("/admin/api/infer", {"examples": many}),
                       ("/admin/api/check", {**NHI, "counter_examples": many}),
                       ("/admin/api/apply", {"op": {**NHI, "examples": many}, "etag": "x"}),
                       ("/admin/api/ai/suggest", {"examples": many})):
        r = client.post(path, json=body)
        assert r.status_code == 422 and "20" in r.json()["error"], path
    r = client.post("/admin/api/infer", json={"examples": ["0" * 201]})
    assert r.status_code == 422 and "200" in r.json()["error"]
    r = client.post("/admin/api/ai/suggest", json={"examples": ["0000 1234 5678"], "name": "名" * 201})
    assert r.status_code == 422 and r.json()["error"] == "名稱最多 200 字"
    r = client.post("/admin/api/infer", content=b"{" + b" " * 100_000 + b"}", headers=JSON)
    assert r.status_code == 413
    assert client.post("/admin/api/infer", content=b"{oops", headers=JSON).status_code == 422
    assert client.post("/admin/api/infer", json=[1]).status_code == 422


# ---- 版本 ----------------------------------------------------------------------

def test_revert_preview_and_revert(make):
    client = make()
    assert apply(client, NHI).status_code == 200
    previous = client.get("/admin/api/history").json()["versions"][1]["number"]
    r = client.post("/admin/api/revert/preview", json={"number": previous})
    changes = r.json()["changes"]
    assert r.status_code == 200 and changes[0]["exposes"] is True and "健保卡號" in changes[0]["text"]
    r = client.post("/admin/api/revert", json={"number": previous, "etag": etag(client)})
    assert r.status_code == 200 and "健保卡號" not in labels(r.json())
    assert client.get("/admin/api/history").json()["versions"][0]["source"] == "revert"
    assert "0000 1234 5678" in client.post("/scan", json={"text": "0000 1234 5678"}).json()["redacted"]
    assert client.post("/admin/api/revert/preview", json={"number": 99}).status_code == 404
    assert client.post("/admin/api/revert", json={"number": 99, "etag": etag(client)}).status_code == 404
    assert client.post("/admin/api/revert", json={"number": previous, "etag": "stale"}).status_code == 409


def test_history_changes(make):
    client = make()
    assert apply(client, NHI).status_code == 200
    client.path.write_text(client.path.read_text(encoding="utf-8").replace("mask_phone", "mask"), encoding="utf-8")
    assert apply(client, {"op": "set_builtin", "type": "email", "action": "mask"}).status_code == 200
    versions = client.get("/admin/api/history").json()["versions"]
    manual = next(v for v in versions if v["source"] == "manual")
    changes = client.get(f"/admin/api/history/{manual['number']}/changes").json()["changes"]
    assert [c["text"] for c in changes] == ["手機改成整段遮掉"]
    first = client.get("/admin/api/history/2/changes").json()["changes"]
    assert [c["text"] for c in first] == ["新增要遮：健保卡號"]
    assert client.get("/admin/api/history/1/changes").status_code == 200  # 第 1 版與預設設定比
    assert client.get("/admin/api/history/99/changes").status_code == 404


def test_unexpected_error_is_plain(make, monkeypatch, caplog):
    debug_logs(caplog)
    client = make()
    def boom(*a, **k): raise ValueError("PASTEDCANARY")
    monkeypatch.setattr(api, "trial", boom)
    r = client.post("/admin/api/trial", json={"text": PASTED})
    assert r.status_code == 500 and "PASTEDCANARY" not in r.text and "PASTEDCANARY" not in caplog.text
    assert "ValueError" in caplog.text


def test_create_app_without_store_has_no_admin(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("", encoding="utf-8")
    client = TestClient(create_app(ConfigWatcher(p, interval=0), FakeSink()))
    assert client.get("/admin/api/state").status_code == 404


# ---- 實際的閘門入口 --------------------------------------------------------------

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_real_serve_check_pattern(tmp_path):
    """真正以安裝的 `log-dlp serve` 啟動：check_pattern 的 spawn 子行程要能在這個入口下啟動。"""
    exe = shutil.which("log-dlp", path=str(Path(sys.executable).parent))
    assert exe, "找不到 log-dlp 指令"
    cfg = tmp_path / "dlp.yaml"
    cfg.write_text(SOURCE, encoding="utf-8")
    port = _free_port()
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    env.pop("GEMINI_API_KEY", None)
    proc = subprocess.Popen([exe, "serve", "--config", str(cfg),
                             "--host", "127.0.0.1", "--port", str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.time() + 30
        while True:
            try:
                if httpx.get(f"{base}/healthz", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            assert proc.poll() is None and time.time() < deadline, "閘門沒有啟動"
            time.sleep(0.2)
        body = {k: v for k, v in NHI.items() if k != "op"}
        r = httpx.post(f"{base}/admin/api/check", json=body, timeout=90)
        assert r.status_code == 200 and r.json()["ok"] is True, r.text
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_admin_pages_cannot_be_framed(make):
    client = make()
    for method, path in (("GET", "/admin"), ("GET", "/admin/static/admin.js"), ("GET", "/admin/api/state"),
                         ("GET", "/admin/api/nope"), ("POST", "/admin/api/trial")):
        r = client.request(method, path, headers=JSON, content="{}")
        assert r.headers.get("x-frame-options") == "DENY", path
        assert r.headers.get("content-security-policy") == "frame-ancestors 'none'", path
    r = make(host="10.0.0.5").get("/admin")
    assert r.status_code == 403 and r.headers.get("x-frame-options") == "DENY"
    assert "x-frame-options" not in client.get("/healthz").headers


# ---- 金鑰換過了 ------------------------------------------------------------------

OLD_PEPPER = "old-pepper-for-test-0123456789abcdef"
NEW_PEPPER = "new-pepper-for-test-0123456789abcdef"


@pytest.fixture
def gate(tmp_path, monkeypatch):
    """模擬帶設定檔啟動的閘門（有金鑰指紋紀錄）；每呼叫一次就是一次重新啟動。"""
    from log_dlp.admin.pepperwatch import PepperWatch

    p = tmp_path / "dlp.yaml"
    p.write_text(SOURCE, encoding="utf-8")

    def _start(pepper):
        if pepper is None:
            monkeypatch.delenv("DLP_PEPPER", raising=False)
        else:
            monkeypatch.setenv("DLP_PEPPER", pepper)
        store = ConfigStore(p)
        app = create_app(ConfigWatcher(p, interval=0), FakeSink(), store, admin_token=CODE,
                         pepper_watch=PepperWatch(store.dir))
        app.dependency_overrides[api.client_host] = lambda: "127.0.0.1"
        client = TestClient(app, base_url=BASE)
        client.store, client.path = store, p
        return client
    return _start


def pseudonym_status(client):
    return client.get("/admin/api/state").json()["pseudonym"]["status"]


def test_state_pseudonym_status_without_watch(make, monkeypatch):
    assert make().get("/admin/api/state").json()["pseudonym"] == {"status": "missing"}
    monkeypatch.setenv("DLP_PEPPER", OLD_PEPPER)
    assert make().get("/admin/api/state").json()["pseudonym"] == {"status": "ok"}


def test_state_action_labels_follow_pepper(make, monkeypatch):
    labels = make().get("/admin/api/state").json()["action_labels"]
    assert labels["hmac"] == "假名化（未啟用，目前以整段遮掉代替）"
    assert labels["keep_last4"] == "只留後四碼" and labels["keep_ends"] == "自訂"
    monkeypatch.setenv("DLP_PEPPER", OLD_PEPPER)
    assert make().get("/admin/api/state").json()["action_labels"]["hmac"] == "假名化（換成固定代號）"


def test_pepper_changed_warns_until_acknowledged(gate, caplog):
    caplog.set_level(logging.DEBUG)
    first = gate(OLD_PEPPER)
    assert pseudonym_status(first) == "ok"
    assert first.get("/healthz").json()["degraded"] == []

    client = gate(NEW_PEPPER)
    assert pseudonym_status(client) == "changed"
    h = client.get("/healthz").json()
    assert h["status"] == "degraded" and h["degraded"] == ["金鑰換過了"]
    assert set(h) == {"status", "version", "config_version", "config_error", "degraded", "archive"}

    versions_before = len(client.store.history())
    text_before = client.path.read_text(encoding="utf-8")
    r = client.post("/admin/api/pepper/ack", json={"etag": etag(client)})
    assert r.status_code == 200, r.text
    assert r.json()["pseudonym"] == {"status": "ok"} and "etag" in r.json()
    assert client.get("/healthz").json()["degraded"] == []
    history = client.store.history()
    assert len(history) > versions_before and history[0].summary == "確認金鑰已更換"
    assert client.path.read_text(encoding="utf-8") == text_before
    assert pseudonym_status(gate(NEW_PEPPER)) == "ok"  # 重新啟動後仍記得

    for p in client.path.parent.rglob("*"):
        if p.is_file():
            assert NEW_PEPPER not in p.read_text(encoding="utf-8")
            assert OLD_PEPPER not in p.read_text(encoding="utf-8")
    assert NEW_PEPPER not in caplog.text and OLD_PEPPER not in caplog.text


def test_pepper_ack_only_when_changed(gate, make):
    client = gate(OLD_PEPPER)
    r = client.post("/admin/api/pepper/ack", json={"etag": etag(client)})
    assert r.status_code == 409 and isinstance(r.json()["error"], str)
    assert client.store.history() == []
    missing = gate(None)
    assert pseudonym_status(missing) == "missing"
    assert missing.post("/admin/api/pepper/ack", json={"etag": etag(missing)}).status_code == 409
    no_watch = make()
    assert no_watch.post("/admin/api/pepper/ack", json={"etag": etag(no_watch)}).status_code == 409


def test_pepper_ack_needs_etag_and_protections(gate):
    assert pseudonym_status(gate(OLD_PEPPER)) == "ok"
    client = gate(NEW_PEPPER)
    assert client.post("/admin/api/pepper/ack", json={}).status_code == 422
    r = client.post("/admin/api/pepper/ack", json={"etag": "stale"})
    assert r.status_code == 409 and r.json() == {"error": "設定剛被改過，請重新整理再改"}
    assert client.post("/admin/api/pepper/ack", content='{"etag": "x"}',
                       headers={"Content-Type": "text/plain"}).status_code == 415
    assert client.post("/admin/api/pepper/ack", json={"etag": etag(client)},
                       headers={"Origin": "http://evil.example"}).status_code == 403
    assert pseudonym_status(client) == "changed" and client.store.history() == []


def test_simultaneous_pepper_acks_write_one_entry(gate, monkeypatch):
    import threading
    import time as _time

    assert pseudonym_status(gate(OLD_PEPPER)) == "ok"
    client = gate(NEW_PEPPER)
    tag = etag(client)
    real_save = client.store.save

    def slow_save(*args, **kwargs):
        _time.sleep(0.3)  # 讓第二個確認在第一個寫完前進來
        return real_save(*args, **kwargs)
    monkeypatch.setattr(client.store, "save", slow_save)
    codes = []
    threads = [threading.Thread(target=lambda: codes.append(
        client.post("/admin/api/pepper/ack", json={"etag": tag}).status_code)) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(codes) == [200, 409]
    assert [v.summary for v in client.store.history()].count("確認金鑰已更換") == 1


# ---- 查代號 ----------------------------------------------------------------------

LOOKUP_PEPPER = "lookup-pepper-for-test-0123456789abcd"
LOOKUP_SOURCE = (SOURCE + "custom:\n"
                 "  - name: 健保卡號\n    pattern: 'NHI[0-9]{8}'\n    action: hmac\n    prefix: NHI_\n"
                 "  - name: 沒前綴\n    pattern: 'NP[0-9]{8}'\n    action: hmac\n")
TW_ID = "A123456789"


@pytest.fixture
def lookup_gate(tmp_path, monkeypatch):
    """帶設定檔啟動、有換算紀錄的閘門。"""
    from log_dlp.admin.lookup import LookupLog, RateLimit

    def _start(yaml_text=LOOKUP_SOURCE, pepper=LOOKUP_PEPPER, host="127.0.0.1", per_minute=30):
        if pepper is None:
            monkeypatch.delenv("DLP_PEPPER", raising=False)
        else:
            monkeypatch.setenv("DLP_PEPPER", pepper)
        p = tmp_path / "dlp.yaml"
        p.write_text(yaml_text, encoding="utf-8")
        store = ConfigStore(p)
        lookups = LookupLog(store.dir / "lookups.jsonl")
        sink = FakeSink()
        app = create_app(ConfigWatcher(p, interval=0), sink, store, admin_token=CODE,
                         lookup_log=lookups, rate_limit=RateLimit(per_minute))
        app.dependency_overrides[api.client_host] = lambda: host
        client = TestClient(app, base_url=BASE)
        client.store, client.path, client.lookups, client.sink = store, p, lookups, sink
        return client
    return _start


def lookup(client, type_="tw_id", value=TW_ID, **kw):
    return client.post("/admin/api/lookup", json={"type": type_, "value": value}, **kw)


def records(client):
    path = client.store.dir / "lookups.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_lookup_returns_same_code_as_gate(lookup_gate, caplog):
    from log_dlp.pseudonym import pseudonym

    debug_logs(caplog)
    client = lookup_gate()
    r = lookup(client, value=" a123456789 ")
    expected = pseudonym(LOOKUP_PEPPER, "tw_id", TW_ID, "ID_")
    assert r.status_code == 200 and r.json() == {"code": expected}
    assert client.post("/ingest", json=[{"log": f"id={TW_ID}"}]).status_code == 200
    assert expected in json.dumps(client.sink.docs, ensure_ascii=False)  # 與閘門實際寫進 ES 的代號相同
    nhi = lookup(client, "健保卡號", "NHI12345678")
    assert nhi.json() == {"code": pseudonym(LOOKUP_PEPPER, "健保卡號", "NHI12345678", "NHI_")}

    assert [(r["type"], r["ok"]) for r in records(client)] == [("tw_id", True), ("健保卡號", True)]
    assert all(set(r) == {"time", "type", "ok"} for r in records(client))
    items = client.get("/admin/api/lookups").json()["items"]
    assert [(i["type"], i["ok"]) for i in items] == [("健保卡號", True), ("tw_id", True)]
    # 號碼與代號都不留在任何檔案、log
    for p in client.path.parent.rglob("*"):
        if p.is_file():
            text = p.read_text(encoding="utf-8")
            for secret in (TW_ID, "a123456789", "NHI12345678", expected, nhi.json()["code"], LOOKUP_PEPPER):
                assert secret not in text, p.name
    for secret in (TW_ID, "a123456789", "NHI12345678", expected, nhi.json()["code"], LOOKUP_PEPPER):
        assert secret not in caplog.text


def test_lookup_rate_limited(lookup_gate):
    client = lookup_gate()
    assert all(lookup(client).status_code == 200 for _ in range(30))
    r = lookup(client)
    assert r.status_code == 429 and r.json() == {"error": "換算太頻繁，請稍後再試"}
    recs = records(client)
    assert len(recs) == 31 and recs[-1]["ok"] is False and recs[-1]["type"] == "tw_id"


def test_lookup_failures_count_toward_limit(lookup_gate):
    client = lookup_gate(per_minute=2)
    assert lookup(client, "phone", "0912345678").status_code == 422
    assert lookup(client, value=" ").status_code == 422
    assert lookup(client).status_code == 429
    assert [r["ok"] for r in records(client)] == [False, False, False]


def test_lookup_disabled_404(lookup_gate):
    client = lookup_gate(LOOKUP_SOURCE + "admin:\n  lookup_enabled: false\n", per_minute=1)
    for _ in range(2):
        r = lookup(client)
        assert r.status_code == 404 and r.json() == {"error": "找不到這個頁面"}
    assert client.get("/admin/api/lookups").status_code == 404
    assert records(client) == []
    assert client.get("/admin/api/state").json()["lookup"]["enabled"] is False
    assert client.post("/scan", json={"text": TW_ID}).json()  # 假名化本身照常


def test_lookup_without_lookup_log_404(make):
    client = make()
    assert lookup(client).status_code == 404
    assert client.get("/admin/api/lookups").status_code == 404
    assert client.get("/admin/api/state").json()["lookup"]["enabled"] is False


def test_lookup_type_not_pseudonymized_422(lookup_gate):
    client = lookup_gate()
    for type_ in ("phone", "沒前綴", "不存在的類型"):
        r = lookup(client, type_, "0912345678")
        assert r.status_code == 422 and "0912345678" not in r.text
        assert set(r.json()) == {"error"}
    assert [r["ok"] for r in records(client)] == [False, False, False]
    assert [r["type"] for r in records(client)][:2] == ["phone", "沒前綴"]
    assert "不存在的類型" not in (client.store.dir / "lookups.jsonl").read_text(encoding="utf-8")


def test_lookup_without_pepper_503(lookup_gate):
    client = lookup_gate(pepper=None)
    r = lookup(client)
    assert r.status_code == 503 and r.json() == {"error": "假名化未啟用"}
    assert records(client)[-1]["ok"] is False


def test_lookup_value_limits(lookup_gate):
    client = lookup_gate()
    for value in ("", "   ", "A" * 201):
        r = lookup(client, value=value)
        assert r.status_code == 422 and set(r.json()) == {"error"}
    assert lookup(client, value="A" * 200).status_code == 200
    assert client.post("/admin/api/lookup", json={"type": "tw_id"}).status_code == 422
    assert client.post("/admin/api/lookup", json={"type": "tw_id", "value": 123}).status_code == 422


def test_lookup_record_unwritable_503_without_code(lookup_gate, monkeypatch):
    from log_dlp.pseudonym import pseudonym

    client = lookup_gate()

    def broken(*args, **kwargs):
        raise PermissionError("disk")
    monkeypatch.setattr(client.lookups, "record", broken)
    r = lookup(client)
    assert r.status_code == 503 and set(r.json()) == {"error"}
    code = pseudonym(LOOKUP_PEPPER, "tw_id", TW_ID, "ID_")
    assert code not in r.text and code[3:] not in r.text


def test_lookup_access_protections(lookup_gate):
    remote = LOOKUP_SOURCE + "admin:\n  allow_from: [127.0.0.1, 172.19.0.1]\n"
    client = lookup_gate(remote, host="172.19.0.1")
    assert lookup(client).status_code == 403
    assert client.get("/admin/api/lookups").status_code == 403
    sid = login(client)
    assert lookup(client, headers={HEADER: sid}).status_code == 200
    assert client.get("/admin/api/lookups", headers={HEADER: sid}).status_code == 200
    local = lookup_gate()  # 同一個設定資料夾：上面成功那一筆已在紀錄裡
    assert len(records(local)) == 1
    assert lookup(local, headers={"Origin": "http://evil.example"}).status_code == 403
    assert local.post("/admin/api/lookup", content=json.dumps({"type": "tw_id", "value": TW_ID}),
                      headers={"Content-Type": "text/plain"}).status_code == 415
    assert len(records(local)) == 1  # 被擋下的請求不算換算


def test_previews_show_placeholder_not_code(lookup_gate):
    """/scan 與設定畫面的所有預覽不算真代號（否則等於沒有次數上限的換算工具）：只顯示前綴 + 12 個 *。"""
    from log_dlp.pseudonym import pseudonym

    client = lookup_gate()
    code = pseudonym(LOOKUP_PEPPER, "tw_id", TW_ID, "ID_")
    nhi_code = pseudonym(LOOKUP_PEPPER, "健保卡號", "NHI12345678", "NHI_")
    shown = "ID_" + "*" * 12
    scan = client.post("/scan", json={"text": f"id={TW_ID}"}).json()
    assert scan["redacted"] == "id=" + shown and scan["findings"][0]["action"] == "hmac"
    record = client.post("/scan", json={"record": {"log": f"id={TW_ID}", "nhi": "NHI12345678"}}).json()
    assert record["redacted"] == {"log": "id=" + shown, "nhi": "NHI_" + "*" * 12}
    trial = client.post("/admin/api/trial", json={"text": f"id={TW_ID}"}).json()
    assert trial["redacted"] == "id=" + shown and trial["marks"][0]["replacement"] == shown
    op = {"op": "add_custom", "name": "會員", "pattern": "M[0-9]{6}", "action": "hmac", "prefix": "MEM_",
          "examples": ["M123456"], "counter_examples": []}
    trial_op = client.post("/admin/api/trial", json={"text": "M123456", "op": op}).json()
    assert trial_op["redacted"] == "MEM_" + "*" * 12
    check = client.post("/admin/api/check", json={k: v for k, v in op.items() if k != "op"})
    assert check.status_code == 200, check.text
    assert check.json()["rows"][0]["after"] == "MEM_" + "*" * 12
    state = client.get("/admin/api/state").text
    assert shown in state
    member = pseudonym(LOOKUP_PEPPER, "會員", "M123456", "MEM_")
    for text in (json.dumps(scan), json.dumps(record), json.dumps(trial), json.dumps(trial_op), check.text, state):
        for real in (code, nhi_code, member):
            assert real not in text and real[-12:] not in text


def test_lookup_lone_surrogate_is_converted(lookup_gate):
    from log_dlp.pseudonym import pseudonym

    client = lookup_gate()
    # JSON 的 "\ud800" 是單獨的代理字元；不能 500，要跟閘門一樣換算
    r = client.post("/admin/api/lookup", content=json.dumps({"type": "健保卡號", "value": "NHI\ud800"}),
                    headers={"Content-Type": "application/json"})
    assert r.status_code == 200
    assert r.json() == {"code": pseudonym(LOOKUP_PEPPER, "健保卡號", "NHI\ud800", "NHI_")}


def test_state_lookup_types_exclude_secrets(lookup_gate):
    client = lookup_gate("builtin:\n  password: hmac\n  jwt: hmac\n")
    types = [t["type"] for t in client.get("/admin/api/state").json()["lookup"]["types"]]
    assert types == ["tw_id", "arc_id"]
    r = lookup(client, "password", "hunter2")
    assert r.status_code == 422 and "hunter2" not in r.text


def test_state_lists_lookup_types(lookup_gate):
    s = lookup_gate(LOOKUP_SOURCE + "  - name: 留頭尾\n    pattern: 'KE[0-9]{8}'\n    action: keep_ends\n"
                    "    front: 1\n    back: 1\n    prefix: KE_\n").get("/admin/api/state").json()
    assert s["lookup"] == {"enabled": True, "types": [
        {"type": "tw_id", "label": "身分證"}, {"type": "arc_id", "label": "居留證"},
        {"type": "健保卡號", "label": "健保卡號"}]}


def test_lookup_value_without_number_422(lookup_gate):
    client = lookup_gate("builtin:\n  phone: hmac\n")
    fullwidth_dashes = chr(0xFF0D) * 3  # 全形連字號，NFKC 後變成 "-"
    minus_signs = chr(0x2212) * 3
    cases = [("tw_id", "---"), ("phone", "abc"), ("tw_id", fullwidth_dashes), ("tw_id", minus_signs),
             ("tw_id", chr(0x2014) + " " + chr(0x2013))]
    for type_, value in cases:
        r = lookup(client, type_, value)
        assert r.status_code == 422 and r.json() == {"error": "請輸入號碼"}, (type_, r.text)
    assert lookup(client, value=" ").json() == {"error": "請輸入號碼"}
    assert lookup(client, value="A" * 201).json() == {"error": "號碼最多 200 字"}
    recs = records(client)
    assert len(recs) == len(cases) + 2 and all(r["ok"] is False for r in recs)


def test_pages_and_static_revalidate_every_time(make):
    # 沒有 Cache-Control 時瀏覽器會自己猜快取多久：升級閘門後可能還在跑舊的 js，和新的 html 對不起來
    client = make()
    for path in ("/admin", "/admin/static/admin.js", "/admin/static/archive.js", "/admin/static/admin.css"):
        r = client.get(path)
        assert r.status_code == 200, path
        assert r.headers.get("cache-control") == "no-cache", path


def test_access_revoke():
    access = api._Access("code-0123456789abcdef0123")
    a, b = access.new_session(), access.new_session()
    access.revoke(a)
    assert not access.session_ok(a) and access.session_ok(b)
    access.revoke(a)          # 已作廢的再作廢一次：不出錯
    access.revoke("made-up")  # 不認得的：不出錯
    access.revoke("")
    assert access.session_ok(b)
