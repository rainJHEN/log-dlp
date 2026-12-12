import json

import pytest
from fastapi.testclient import TestClient

from log_dlp import __version__
from log_dlp.server import create_app
from log_dlp.sink import SinkUnavailable
from log_dlp.watcher import ConfigWatcher

CANARY = "Z299999992"


class FakeSink:
    def __init__(self, reject=(), down=False): self.reject, self.down, self.docs = list(reject), down, []
    def write(self, docs):
        if self.down: raise SinkUnavailable()
        self.docs.extend(docs); r, self.reject = self.reject, []; return r


@pytest.fixture
def make(tmp_path):
    def _make(sink, yaml_text=""):
        p = tmp_path / "c.yaml"; p.write_text(yaml_text, encoding="utf-8")
        return TestClient(create_app(ConfigWatcher(p, interval=0), sink)), p
    return _make


def test_ingest_writes_redacted(make):
    sink = FakeSink(); client, _ = make(sink)
    r = client.post("/ingest", json=[{"log": f"id {CANARY}", "container_name": "/victim-app"}])
    assert r.status_code == 200 and r.json() == {"accepted": 1}
    assert CANARY not in json.dumps([d for _, d in sink.docs])


def test_ingest_rejects_non_array(make):
    client, _ = make(FakeSink())
    assert client.post("/ingest", json={"log": "x"}).status_code == 400


def test_store_down_returns_503(make):
    client, _ = make(FakeSink(down=True))
    assert client.post("/ingest", json=[{"log": "x"}]).status_code == 503


def test_rejected_doc_rewritten_as_error(make):
    sink = FakeSink(reject=[0]); client, _ = make(sink)
    assert client.post("/ingest", json=[{"log": f"id {CANARY}"}]).status_code == 200
    assert sink.docs[-1][1]["log"] == "[DLP_ERROR]"


def test_processing_exception_never_leaks(make, monkeypatch, caplog):
    sink = FakeSink(); client, _ = make(sink)
    def boom(*a, **k): raise ValueError(CANARY)
    monkeypatch.setattr("log_dlp.server.process", boom)
    r = client.post("/ingest", json=[{"log": f"rid=abc {CANARY}"}])
    assert r.status_code == 200 and CANARY not in r.text
    assert CANARY not in json.dumps([d for _, d in sink.docs]) and CANARY not in caplog.text
    assert "ValueError" in caplog.text and "abc" in caplog.text
    assert client.get("/stats").json()["errors"] == 1


def test_scan_text_has_no_original_value(make):
    client, _ = make(FakeSink())
    body = client.post("/scan", json={"text": f"id {CANARY}"}).json()
    assert CANARY not in json.dumps(body) and body["findings"][0]["type"] == "tw_id"


def test_hot_reload_custom_rule(make):
    client, p = make(FakeSink())
    assert "EX20261019" in client.post("/scan", json={"text": "EX20261019"}).json()["redacted"]
    p.write_text("custom:\n  - {name: exam_ticket, pattern: 'EX\\d{8}', action: mask}\n", encoding="utf-8")
    assert client.post("/scan", json={"text": "EX20261019"}).json()["redacted"] == "[exam_ticket]"


def test_healthz_and_stats(make):
    client, p = make(FakeSink())
    client.post("/ingest", json=[{"log": "password=abc id A123456789"}])
    s = client.get("/stats").json()
    assert s["processed"] == 1 and s["dropped"] == 1 and s["by_type"]["tw_id"] == 1 and s["version"] == __version__
    h = client.get("/healthz").json()
    assert h["status"] == "degraded" and "hmac→mask" in h["degraded"] and h["version"] == __version__
    p.write_text("builtin: [oops", encoding="utf-8")
    assert client.get("/healthz").json()["config_error"]


# 以下為 brief 之外補強的邊界情況

def test_scan_record_and_invalid_bodies(make):
    client, _ = make(FakeSink())
    body = client.post("/scan", json={"record": {"log": f"id {CANARY}", "n": 1}}).json()
    assert CANARY not in json.dumps(body) and body["redacted"]["n"] == 1
    assert body["findings"][0]["path"] == "log"
    for bad in ({"text": 1}, {"record": "x"}, {}, [1]):
        assert client.post("/scan", json=bad).status_code == 422
    assert client.post("/scan", content=b"{oops").status_code == 422


def test_ingest_invalid_json_is_400(make):
    client, _ = make(FakeSink())
    assert client.post("/ingest", content=b"[oops").status_code == 400


def test_still_rejected_returns_503(make):
    class AlwaysReject(FakeSink):
        def write(self, docs):
            self.docs.extend(docs); return list(range(len(docs)))
    client, _ = make(AlwaysReject())
    assert client.post("/ingest", json=[{"log": "x"}]).status_code == 503


def test_unexpected_sink_error_returns_503(make, caplog):
    class Broken(FakeSink):
        def write(self, docs): raise KeyError(CANARY)
    client, _ = make(Broken())
    r = client.post("/ingest", json=[{"log": "x"}])
    assert r.status_code == 503 and CANARY not in r.text and CANARY not in caplog.text
    assert "KeyError" in caplog.text


def test_non_object_element_becomes_error_record(make):
    sink = FakeSink(); client, _ = make(sink)
    assert client.post("/ingest", json=[CANARY]).status_code == 200
    assert CANARY not in json.dumps([d for _, d in sink.docs]) and sink.docs[0][1]["log"] == "[DLP_ERROR]"


def test_scan_exception_never_leaks(make, monkeypatch, caplog):
    client, _ = make(FakeSink())
    def boom(*a, **k): raise ValueError(CANARY)
    monkeypatch.setattr("log_dlp.server.process", boom)
    r = client.post("/scan", json={"record": {"log": f"rid=r1 {CANARY}"}})
    assert r.status_code == 500 and CANARY not in r.text and CANARY not in caplog.text
    assert "ValueError" in caplog.text and "r1" in caplog.text


def test_rejected_doc_does_not_leak_metadata(make):
    sink = FakeSink(reject=[1]); client, _ = make(sink)
    batch = [{"log": "ok", "container_name": "/victim-app", "date": 1760860800.12},
             {"log": "x", "container_name": "A123456789"}]
    assert client.post("/ingest", json=batch).status_code == 200
    assert "A123456789" not in json.dumps([d for _, d in sink.docs])
    assert sink.docs[0][1]["container_name"] == "/victim-app" and sink.docs[0][1]["date"] == 1760860800.12
    assert sink.docs[-1][0] == sink.docs[1][0]  # 改寫沿用原 _id


def test_rejected_doc_drops_nested_metadata(make):
    sink = FakeSink(reject=[0]); client, _ = make(sink)
    assert client.post("/ingest", json=[{"log": "x", "date": {"v": "A123456789"}}]).status_code == 200
    assert "A123456789" not in json.dumps([d for _, d in sink.docs])


def test_recursion_error_record_does_not_leak_metadata(make):
    sink = FakeSink(); client, _ = make(sink)
    deep = "x"
    for _ in range(2000):
        deep = {"a": deep}
    body = '[{"log": "x", "container_name": "A123456789", "deep": ' + json.dumps(deep) + "}]"
    assert client.post("/ingest", content=body.encode()).status_code == 200
    out = json.dumps([d for _, d in sink.docs])
    assert "A123456789" not in out and "[DLP_ERROR]" in out


@pytest.mark.parametrize("log, leaked", [("grid=A123456789", "A123456789"), ("rid=0912345678", "0912345678")])
def test_rid_never_logs_sensitive_value(make, monkeypatch, caplog, log, leaked):
    client, _ = make(FakeSink())
    def boom(*a, **k): raise ValueError()
    monkeypatch.setattr("log_dlp.server.process", boom)
    assert client.post("/ingest", json=[{"log": log}]).status_code == 200
    assert "ValueError" in caplog.text and leaked not in caplog.text


def test_rid_logged_when_clean(make, monkeypatch, caplog):
    client, _ = make(FakeSink())
    def boom(*a, **k): raise ValueError()
    monkeypatch.setattr("log_dlp.server.process", boom)
    client.post("/ingest", json=[{"log": "GET / rid=9048cc6b01c18fe4"}])
    assert "rid=9048cc6b01c18fe4" in caplog.text


def test_ingest_deeply_nested_json_is_400(make):
    client, _ = make(FakeSink())
    r = client.post("/ingest", content=b"[" * 100000)
    assert r.status_code == 400 and "[[" not in r.text
