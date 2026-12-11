"""閘門的封存寫入順序、ES 文件的封存編號與代號、錨點送 ES、/healthz 的封存狀態。"""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from log_dlp.archive import ArchiveError, ArchiveWriter
from log_dlp.archive.keys import ArchiveKeys
from log_dlp.archive.reader import read_records
from log_dlp.server import create_app
from log_dlp.sink import SinkUnavailable, doc_id
from log_dlp.watcher import ConfigWatcher

CANARY = "Z299999992"
TEMPLATE = Path(__file__).resolve().parents[2] / "elasticsearch" / "logs-redacted-template.json"


def _archive_lines(directory: Path) -> int:
    return sum(len(p.read_text("utf-8").splitlines()) for p in directory.glob("????-??-??.jsonl"))


class FakeSink:
    """記錄呼叫順序；寫 ES 當下也記下封存檔已經有幾行。"""

    def __init__(self, archive_dir: Path | None = None, anchor_down: bool = False):
        self.archive_dir, self.anchor_down = archive_dir, anchor_down
        self.docs, self.calls, self.anchors, self.lines_at_write = [], [], [], []

    def write(self, docs):
        self.calls.append("write")
        if self.archive_dir is not None:
            self.lines_at_write.append(_archive_lines(self.archive_dir))
        self.docs.extend(docs)
        return []

    def index_one(self, index, doc, doc_id=None):
        self.calls.append("anchor")
        if self.anchor_down:
            raise SinkUnavailable()
        self.anchors.append((index, doc_id, doc))


@pytest.fixture
def keys():
    return ArchiveKeys(aes=bytes.fromhex("11" * 32),
                       signing=Ed25519PrivateKey.from_private_bytes(bytes.fromhex("22" * 32)))


class Gate:
    def __init__(self, tmp_path, keys, yaml_text="", every=100, anchor_down=False):
        self.dir = tmp_path / "archive"
        self.cfg = tmp_path / "c.yaml"
        self.cfg.write_text(yaml_text, encoding="utf-8")
        self.keys = keys
        self.writer = ArchiveWriter(self.dir, keys, every=every)
        self.sink = FakeSink(self.dir, anchor_down=anchor_down)
        self.client = TestClient(create_app(ConfigWatcher(self.cfg, interval=0), self.sink,
                                            archive=self.writer, anchor_sink=self.sink))

    def read(self, ids):
        now = datetime.now(timezone.utc)
        return read_records(self.dir, self.keys, set(ids), now - timedelta(days=2), now + timedelta(days=2))


@pytest.fixture
def app_with_archive(tmp_path, keys):
    return lambda **kw: Gate(tmp_path, keys, **kw)


@pytest.fixture
def app_without_archive(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("", encoding="utf-8")
    sink = FakeSink()
    return TestClient(create_app(ConfigWatcher(p, interval=0), sink)), sink


def test_ingest_archives_before_es(app_with_archive):
    g = app_with_archive()
    r = g.client.post("/ingest", json=[{"log": f"id {CANARY}"}, {"log": "hello"}])
    assert r.status_code == 200
    assert g.sink.lines_at_write == [2]          # 送 ES 的當下，封存檔已經有這兩行


def test_ingest_archive_failure_503_no_es(app_with_archive, monkeypatch, caplog):
    g = app_with_archive()

    def boom(entries):
        raise ArchiveError(f"磁碟滿了 {CANARY}")
    monkeypatch.setattr(g.writer, "append", boom)
    r = g.client.post("/ingest", json=[{"log": "hello"}])
    assert r.status_code == 503
    assert "write" not in g.sink.calls and g.sink.docs == []
    assert "ArchiveError" in caplog.text and CANARY not in caplog.text
    h = g.client.get("/healthz").json()
    assert h["archive"]["last_write_ok"] is False and "封存寫入失敗" in h["degraded"]
    assert h["status"] == "degraded"


def test_es_doc_has_archive_id_and_pseudonyms(app_with_archive, monkeypatch):
    monkeypatch.setenv("DLP_PEPPER", "pepper-for-archive-test-0123456789abcdef")
    g = app_with_archive(yaml_text="builtin:\n  tw_id: hmac\n")
    raw = {"log": f"id {CANARY}", "date": 1700000000.5}
    assert g.client.post("/ingest", json=[raw]).status_code == 200
    _id, doc = g.sink.docs[0]
    assert _id == doc_id(raw) and doc["dlp"]["archive_id"] == doc_id(raw)
    assert doc["dlp"]["pseudonyms"] and doc["dlp"]["pseudonyms"][0].startswith("ID_")
    found = g.read([_id])[_id]
    assert found.ok and found.kind == "record" and found.content["log"] == f"id {CANARY}"
    row = json.loads(next(g.dir.glob("????-??-??.jsonl")).read_text("utf-8").splitlines()[0])
    assert row["date"] == 1700000000.5


def test_every_record_archived_including_clean(app_with_archive):
    g = app_with_archive()
    batch = [{"log": f"id {CANARY}"}, {"log": "hello"}, {"log": "nothing here", "date": True}]
    assert g.client.post("/ingest", json=batch).status_code == 200
    assert _archive_lines(g.dir) == 3
    rows = [json.loads(x) for x in next(g.dir.glob("????-??-??.jsonl")).read_text("utf-8").splitlines()]
    assert [r["id"] for r in rows] == [doc_id(b) for b in batch]
    assert rows[2]["date"] is None              # date 是布林值不算時間


def test_failed_record_archived_as_error_kind(app_with_archive, monkeypatch):
    g = app_with_archive()

    def boom(*a, **k):
        raise ValueError(CANARY)
    monkeypatch.setattr("log_dlp.server.process", boom)
    raw = {"log": f"rid=abc {CANARY}", "container_name": "/victim-app"}
    assert g.client.post("/ingest", json=[raw, "not-an-object"]).status_code == 200
    found = g.read([doc_id(raw), doc_id("not-an-object")])
    assert found[doc_id(raw)].kind == "error" and found[doc_id("not-an-object")].kind == "error"
    assert CANARY not in json.dumps(found[doc_id(raw)].content)
    assert "[DLP_ERROR]" not in json.dumps(found[doc_id(raw)].content)
    assert all(d["dlp"]["archive_id"] == i for i, d in g.sink.docs)


def test_ingest_archive_after_reload_cvv_off(app_with_archive):
    g = app_with_archive()
    g.cfg.write_text("builtin:\n  cvv: off\n", encoding="utf-8")
    raw = {"log": "card cvv=987 ok"}
    assert g.client.post("/ingest", json=[raw]).status_code == 200
    assert "987" in g.sink.docs[0][1]["log"]                 # ES 那一軌照新設定不遮
    content = g.read([doc_id(raw)])[doc_id(raw)].content
    assert "987" not in json.dumps(content) and "[REDACTED]" in content["log"]


def test_anchor_es_failure_queued(app_with_archive):
    g = app_with_archive(every=1, anchor_down=True)
    assert g.client.post("/ingest", json=[{"log": "a"}]).status_code == 200
    h = g.client.get("/healthz").json()
    assert h["archive"] == {"enabled": True, "last_write_ok": True, "anchors_pending": 1}
    assert "錨點未送進 ES" in h["degraded"]
    g.sink.anchor_down = False
    assert g.client.post("/ingest", json=[{"log": "b"}]).status_code == 200
    assert [(i, d) for i, d, _ in g.sink.anchors] == [("archive-anchors", "0"), ("archive-anchors", "1")]
    assert g.sink.anchors[0][2]["seq"] == 0 and "sig" in g.sink.anchors[0][2]
    h = g.client.get("/healthz").json()
    assert h["archive"]["anchors_pending"] == 0 and "錨點未送進 ES" not in h["degraded"]


def test_archive_disabled_unchanged(app_without_archive, monkeypatch):
    client, sink = app_without_archive
    seen = {}
    from log_dlp import server
    real = server.process

    def spy(*a, **k):
        seen.update(k)
        return real(*a, **k)
    monkeypatch.setattr("log_dlp.server.process", spy)
    assert client.post("/ingest", json=[{"log": f"id {CANARY}"}]).status_code == 200
    doc = sink.docs[0][1]
    assert "archive_id" not in doc["dlp"] and "pseudonyms" in doc["dlp"]
    assert "archive" not in seen and "anchor" not in sink.calls
    h = client.get("/healthz").json()
    assert h["archive"] == {"enabled": False, "last_write_ok": None, "anchors_pending": 0}


# 以下為 brief 之外補強的邊界情況

def test_healthz_archive_ok_after_success(app_with_archive):
    g = app_with_archive()
    assert g.client.get("/healthz").json()["archive"]["last_write_ok"] is None
    g.client.post("/ingest", json=[{"log": "a"}])
    h = g.client.get("/healthz").json()
    assert h["archive"]["last_write_ok"] is True and "封存寫入失敗" not in h["degraded"]


def test_rejected_doc_retry_not_archived_again(tmp_path, keys):
    class Reject(FakeSink):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.first = True

        def write(self, docs):
            super().write(docs)
            r, self.first = ([0] if self.first else []), False
            return r
    d = tmp_path / "archive"
    p = tmp_path / "c.yaml"
    p.write_text("", encoding="utf-8")
    sink = Reject(d)
    client = TestClient(create_app(ConfigWatcher(p, interval=0), sink,
                                   archive=ArchiveWriter(d, keys), anchor_sink=sink))
    raw = {"log": "a"}
    assert client.post("/ingest", json=[raw]).status_code == 200
    assert _archive_lines(d) == 1
    assert sink.docs[-1][1]["log"] == "[DLP_ERROR]" and sink.docs[-1][1]["dlp"]["archive_id"] == doc_id(raw)


@pytest.mark.parametrize("date", [float("nan"), float("inf"), 10 ** 400, "2026-11-01"])
def test_odd_date_archived_as_none(app_with_archive, date):
    g = app_with_archive()
    raw = {"log": "a", "date": date}
    assert g.client.post("/ingest", content=json.dumps([raw]),
                         headers={"content-type": "application/json"}).status_code == 200
    row = json.loads(next(g.dir.glob("????-??-??.jsonl")).read_text("utf-8").splitlines()[0])
    assert row["date"] is None


@pytest.mark.skipif(not TEMPLATE.exists(), reason="只在 sec-scanner 裡跑：需要 elasticsearch/logs-redacted-template.json")
def test_es_template_maps_archive_fields_as_keyword():
    t = json.loads(TEMPLATE.read_text("utf-8"))
    assert t["version"] == 3
    dlp = t["template"]["mappings"]["properties"]["dlp"]["properties"]
    assert dlp["archive_id"] == {"type": "keyword"} and dlp["pseudonyms"] == {"type": "keyword"}
    assert t["template"]["mappings"]["properties"]["date"]["type"] == "date"
