import json
import sys

import pytest

from log_dlp import __version__, cli
from log_dlp.watcher import ConfigWatcher


def test_serve_without_server_extra(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "log_dlp.server", None)      # 模擬只裝基本款
    assert cli.main(["serve"]) == 2
    err = capsys.readouterr().err
    assert f'pip install "log-dlp[server] @ git+https://github.com/rainJHEN/log-dlp@v{__version__}"' in err
    assert ".whl" not in err
    assert 'pip install "log-dlp[server]"' not in err             # 不引導到套件庫（依賴混淆）


def test_serve_config_path_precedence(monkeypatch, tmp_path):
    seen = {}
    def fake_watcher(path, **kw):
        seen["path"] = str(path)
        return ConfigWatcher(path)
    monkeypatch.setattr("uvicorn.run", lambda app, host, port, **kw: seen.update(host=host, port=port))
    monkeypatch.setattr("log_dlp.server.ConfigWatcher", fake_watcher)
    monkeypatch.setenv("DLP_CONFIG", str(tmp_path / "env.yaml"))
    assert cli.main(["serve", "--config", str(tmp_path / "arg.yaml"), "--port", "9999"]) == 0
    assert seen == {"path": str(tmp_path / "arg.yaml"), "host": "0.0.0.0", "port": 9999}


def test_serve_env_config_used_without_flag(monkeypatch, tmp_path):
    seen = {}
    monkeypatch.setattr("uvicorn.run", lambda app, host, port, **kw: seen.update(host=host, port=port))
    monkeypatch.setattr("log_dlp.server.ConfigWatcher", lambda path, **kw: seen.update(path=str(path)) or ConfigWatcher(path))
    monkeypatch.setenv("DLP_CONFIG", str(tmp_path / "env.yaml"))
    assert cli.main(["serve", "--host", "127.0.0.1"]) == 0
    assert seen == {"path": str(tmp_path / "env.yaml"), "host": "127.0.0.1", "port": 8080}


def test_serve_missing_secret_returns_2(monkeypatch, tmp_path, capsys):
    p = tmp_path / "c.yaml"
    p.write_text("output:\n  elasticsearch:\n    username: elastic\n    password_env: ELASTIC_PASSWORD\n", encoding="utf-8")
    monkeypatch.delenv("ELASTIC_PASSWORD", raising=False)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("不應啟動")))
    assert cli.main(["serve", "--config", str(p)]) == 2
    assert "ELASTIC_PASSWORD" in capsys.readouterr().err


def _serve(monkeypatch, tmp_path, *args):
    """跑 log-dlp serve 但不真的啟動，回傳交給 uvicorn 的 app 與參數。"""
    seen = {}
    p = tmp_path / "c.yaml"
    p.write_text("admin:\n  allow_from: [127.0.0.1, 10.0.0.5]\n", encoding="utf-8")
    monkeypatch.setattr("uvicorn.run", lambda app, host, port, **kw: seen.update(app=app, kw=kw))
    assert cli.main(["serve", "--config", str(p), *args]) == 0
    return seen


def test_serve_prints_admin_address_with_code(monkeypatch, tmp_path, capsys):
    code = "fixed-code-for-test-0123456789"
    monkeypatch.setenv("DLP_ADMIN_TOKEN", code)
    seen = _serve(monkeypatch, tmp_path, "--port", "9999")
    out = capsys.readouterr().out
    line = f"設定畫面網址（只在這台電腦開）：http://127.0.0.1:9999/admin?token={code}"
    assert out.count(code) == 1 and line in out.splitlines()

    from fastapi.testclient import TestClient
    from log_dlp.admin import api
    app = seen["app"]
    app.dependency_overrides[api.client_host] = lambda: "10.0.0.5"
    client = TestClient(app, base_url="http://127.0.0.1:9999")
    assert client.get("/admin/api/state").status_code == 403
    r = client.get(f"/admin?token={code}", follow_redirects=False)
    sid = r.headers["location"].split("#s=", 1)[1]
    assert client.get("/admin/api/state", headers={"X-Admin-Session": sid}).status_code == 200


def test_serve_disables_uvicorn_proxy_headers(monkeypatch, tmp_path):
    """來源位址與 scheme 由閘門自己依 admin.trusted_proxies 判斷：uvicorn 不能先照 X-Forwarded-* 改寫 client 與 scheme。"""
    seen = _serve(monkeypatch, tmp_path)
    assert seen["kw"]["proxy_headers"] is False


def test_serve_random_code_and_hidden_in_access_log(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("DLP_ADMIN_TOKEN", raising=False)
    seen = _serve(monkeypatch, tmp_path)
    out = capsys.readouterr().out
    code = out.split("/admin?token=", 1)[1].split()[0]
    assert len(code) >= 32
    access = seen["kw"]["log_config"]["loggers"]["uvicorn.access"]
    assert "hide_access_code" in access["filters"]


def test_serve_wires_lookup_log_next_to_history(monkeypatch, tmp_path):
    monkeypatch.setenv("DLP_PEPPER", "pepper-for-cli-test-0123456789abcdef")
    seen = _serve(monkeypatch, tmp_path)

    from fastapi.testclient import TestClient
    from log_dlp.admin import api
    app = seen["app"]
    app.dependency_overrides[api.client_host] = lambda: "127.0.0.1"
    client = TestClient(app, base_url="http://127.0.0.1:8080")
    r = client.post("/admin/api/lookup", json={"type": "tw_id", "value": "A123456789"})
    assert r.status_code == 200 and r.json()["code"].startswith("ID_")
    assert (tmp_path / "history" / "lookups.jsonl").is_file()
    assert client.get("/admin/api/state").json()["lookup"]["enabled"] is True


ARCHIVE_YAML = "output:\n  archive:\n    enabled: true\n    dir: {dir}\n"


def test_serve_refuses_without_archive_key(tmp_path, monkeypatch, capsys):
    p = tmp_path / "c.yaml"
    p.write_text(ARCHIVE_YAML.format(dir=(tmp_path / "archive").as_posix()), encoding="utf-8")
    monkeypatch.setenv("ARCHIVE_SIGNING_KEY", "22" * 32)
    monkeypatch.setattr("uvicorn.run", lambda *a, **k: (_ for _ in ()).throw(AssertionError("不應啟動")))
    assert cli.main(["serve", "--config", str(p)]) == 2
    err = capsys.readouterr().err
    assert "ARCHIVE_KEY" in err and "22" * 32 not in err


def test_serve_wires_archive_writer(tmp_path, monkeypatch):
    """封存開啟且金鑰齊全：交給 uvicorn 的 app 會先寫封存，ES 文件帶封存編號。"""
    from fastapi.testclient import TestClient
    from log_dlp import sink as sink_mod

    class Fake:
        def __init__(self): self.docs, self.anchors = [], []
        def write(self, docs): self.docs.extend(docs); return []
        def index_one(self, index, doc, doc_id=None): self.anchors.append((index, doc_id))
    fake = Fake()
    monkeypatch.setattr(sink_mod.EsSink, "from_config", classmethod(lambda cls, cfg, env=None: fake))
    archive_dir = tmp_path / "archive"
    p = tmp_path / "c.yaml"
    p.write_text(ARCHIVE_YAML.format(dir=archive_dir.as_posix()), encoding="utf-8")
    monkeypatch.setenv("ARCHIVE_KEY", "11" * 32)
    monkeypatch.setenv("ARCHIVE_SIGNING_KEY", "22" * 32)
    seen = {}
    monkeypatch.setattr("uvicorn.run", lambda app, host, port, **kw: seen.update(app=app, kw=kw))
    assert cli.main(["serve", "--config", str(p)]) == 0
    assert "workers" not in seen["kw"]                       # 封存鏈只能有一個寫入者
    client = TestClient(seen["app"])
    assert client.post("/ingest", json=[{"log": "hello"}]).status_code == 200
    assert len(list(archive_dir.glob("????-??-??.jsonl"))) == 1
    assert "archive_id" in fake.docs[0][1]["dlp"]
    assert client.get("/healthz").json()["archive"]["enabled"] is True


def test_serve_archive_disabled_by_default(tmp_path, monkeypatch):
    seen = _serve(monkeypatch, tmp_path)
    from fastapi.testclient import TestClient
    assert TestClient(seen["app"]).get("/healthz").json()["archive"]["enabled"] is False


SUP_CODE = "supervisor-code-for-cli-test-0123"


def _sup_client(app, host="127.0.0.1"):
    from fastapi.testclient import TestClient
    from log_dlp.admin import api
    app.dependency_overrides[api.client_host] = lambda: host
    return TestClient(app, base_url="http://127.0.0.1:8080")


def test_serve_wires_supervisor_token_without_printing(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("DLP_SUPERVISOR_TOKEN", SUP_CODE)
    seen = _serve(monkeypatch, tmp_path)
    captured = capsys.readouterr()
    assert SUP_CODE not in captured.out and SUP_CODE not in captured.err  # 主管存取碼絕不印出
    client = _sup_client(seen["app"])
    r = client.post("/admin/archive/api/login", json={"token": SUP_CODE})
    assert r.status_code == 200
    state = client.get("/admin/archive/api/state", headers={"X-Archive-Session": r.json()["session"]}).json()
    assert state["enabled"] is False  # 封存沒開


def _serve_recording_create_app(monkeypatch, tmp_path):
    """跑 log-dlp serve，記下交給 create_app 的 kwargs（仍呼叫真的 create_app）。"""
    from log_dlp import server
    real = server.create_app
    seen = {}

    def recording(*a, **kw):
        seen["kwargs"] = kw
        return real(*a, **kw)
    monkeypatch.setattr("log_dlp.server.create_app", recording)
    _serve(monkeypatch, tmp_path)
    return seen["kwargs"]


def test_serve_demo_login_from_env(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("DLP_DEMO_LOGIN", "1")
    kwargs = _serve_recording_create_app(monkeypatch, tmp_path)
    assert kwargs["demo_login"] is True
    out = capsys.readouterr().out
    assert "Demo 帳號密碼登入已開啟：http://127.0.0.1:8080/admin/login" in out.splitlines()
    assert "demo123456" not in out  # 不印帳密


@pytest.mark.parametrize("value", [None, "true", "0"])
def test_serve_demo_login_off_by_default(monkeypatch, tmp_path, capsys, value):
    if value is None:
        monkeypatch.delenv("DLP_DEMO_LOGIN", raising=False)
    else:
        monkeypatch.setenv("DLP_DEMO_LOGIN", value)
    kwargs = _serve_recording_create_app(monkeypatch, tmp_path)
    assert kwargs["demo_login"] is False
    assert "/admin/login" not in capsys.readouterr().out


def test_serve_supervisor_off_without_token(monkeypatch, tmp_path):
    monkeypatch.delenv("DLP_SUPERVISOR_TOKEN", raising=False)
    seen = _serve(monkeypatch, tmp_path)
    r = _sup_client(seen["app"]).post("/admin/archive/api/login", json={"token": SUP_CODE})
    assert r.status_code == 404


@pytest.mark.parametrize("sup_value", [SUP_CODE, f"  {SUP_CODE} "])
def test_serve_supervisor_off_when_same_as_admin_code(monkeypatch, tmp_path, capsys, sup_value):
    monkeypatch.setenv("DLP_ADMIN_TOKEN", SUP_CODE)
    monkeypatch.setenv("DLP_SUPERVISOR_TOKEN", sup_value)
    seen = _serve(monkeypatch, tmp_path)
    captured = capsys.readouterr()
    assert "DLP_SUPERVISOR_TOKEN" in captured.err and "DLP_ADMIN_TOKEN" in captured.err
    assert "主管調閱頁不開放" in captured.err
    assert SUP_CODE not in captured.err  # 警告不印出任何一個存取碼
    assert captured.out.count(SUP_CODE) == 1  # stdout 只有原本那一行設定畫面網址
    r = _sup_client(seen["app"]).post("/admin/archive/api/login", json={"token": SUP_CODE})
    assert r.status_code == 404


def test_serve_supervisor_sees_archive(tmp_path, monkeypatch):
    from log_dlp import sink as sink_mod

    class Fake:
        def write(self, docs): return []
        def index_one(self, index, doc, doc_id=None): pass
    monkeypatch.setattr(sink_mod.EsSink, "from_config", classmethod(lambda cls, cfg, env=None: Fake()))
    p = tmp_path / "c.yaml"
    p.write_text(ARCHIVE_YAML.format(dir=(tmp_path / "archive").as_posix()), encoding="utf-8")
    monkeypatch.setenv("ARCHIVE_KEY", "11" * 32)
    monkeypatch.setenv("ARCHIVE_SIGNING_KEY", "22" * 32)
    monkeypatch.setenv("DLP_SUPERVISOR_TOKEN", SUP_CODE)
    seen = {}
    monkeypatch.setattr("uvicorn.run", lambda app, host, port, **kw: seen.update(app=app))
    assert cli.main(["serve", "--config", str(p)]) == 0
    client = _sup_client(seen["app"])
    sid = client.post("/admin/archive/api/login", json={"token": SUP_CODE}).json()["session"]
    state = client.get("/admin/archive/api/state", headers={"X-Archive-Session": sid}).json()
    assert state["enabled"] is True and state["message"] is None


def test_serve_supervisor_lookup_writes_audit(tmp_path, monkeypatch):
    from log_dlp import sink as sink_mod

    class Fake:
        indexed = []
        def write(self, docs): return []
        def index_one(self, index, doc, doc_id=None): self.indexed.append(index)
        def search_archive_ids(self, code, start, end, limit): return []
    fake = Fake()
    monkeypatch.setattr(sink_mod.EsSink, "from_config", classmethod(lambda cls, cfg, env=None: fake))
    p = tmp_path / "c.yaml"
    p.write_text(ARCHIVE_YAML.format(dir=(tmp_path / "archive").as_posix()), encoding="utf-8")
    monkeypatch.setenv("ARCHIVE_KEY", "11" * 32)
    monkeypatch.setenv("ARCHIVE_SIGNING_KEY", "22" * 32)
    monkeypatch.setenv("DLP_SUPERVISOR_TOKEN", SUP_CODE)
    seen = {}
    monkeypatch.setattr("uvicorn.run", lambda app, host, port, **kw: seen.update(app=app))
    assert cli.main(["serve", "--config", str(p)]) == 0
    client = _sup_client(seen["app"])
    sid = client.post("/admin/archive/api/login", json={"token": SUP_CODE}).json()["session"]
    r = client.post("/admin/archive/api/lookup", headers={"X-Archive-Session": sid},
                    json={"code": "ID_3f9a1c0be27d", "start": "2026-11-01T00:00:00+08:00",
                          "end": "2026-11-01T12:00:00+08:00", "reason": "測試調閱原因"})
    assert r.status_code == 200 and r.json()["count"] == 0
    audit = tmp_path / "history" / "archive-lookups.jsonl"
    assert json.loads(audit.read_text("utf-8").splitlines()[0])["reason"] == "測試調閱原因"
    assert fake.indexed == ["audit-archive"]
