"""主管用代號調閱原文：ES 找封存編號 → 解開封存 → 先寫調閱紀錄才回原文。"""
import base64
import json
from datetime import datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from log_dlp.admin import api
from log_dlp.admin import supervisor as sup
from log_dlp.admin.lookup import RateLimit
from log_dlp.admin.store import ConfigStore
from log_dlp.archive import ArchiveWriter, Entry
from log_dlp.archive.keys import ArchiveKeys
from log_dlp.server import create_app
from log_dlp.sink import EsSink, SinkUnavailable
from log_dlp.watcher import ConfigWatcher

BASE = "http://127.0.0.1:8080"
SUP_CODE = "supervisor-code-abcdefghijklmnop"
SUP_HEADER = "X-Archive-Session"
SOURCE = "builtin:\n  phone: mask_phone\n"
CODE = "ID_3f9a1c0be27d"
START = "2026-11-01T00:00:00+08:00"
END = "2026-11-01T23:59:59+08:00"
REASON = "客訴案件 1234 調查"


def ts(iso: str) -> float:
    return datetime.fromisoformat(iso).timestamp()


class FakeClock:
    def __init__(self, iso):
        self.now = datetime.fromisoformat(iso)

    def __call__(self):
        return self.now


class FakeSink:
    def write(self, docs):
        return []


class FakeEs:
    """假 ES：search_archive_ids 回事先給的 (archive_id, date)；index_one 記下寫入。"""

    def __init__(self):
        self.hits: list[tuple[str, float]] = []
        self.down = False
        self.index_down = False
        self.searches: list[tuple] = []
        self.indexed: list[tuple[str, dict]] = []

    def search_archive_ids(self, code, start, end, limit):
        self.searches.append((code, start, end, limit))
        if self.down:
            raise SinkUnavailable("ES 無法查詢（ConnectionError）")
        return list(self.hits[:limit])

    def index_one(self, index, doc, doc_id=None):
        if self.index_down:
            raise SinkUnavailable("ES 無法寫入（ConnectionError）")
        self.indexed.append((index, dict(doc)))


class Sup:
    def __init__(self, client, es, archive, audit_path, keys, deps):
        self.client, self.es, self.archive, self.audit_path, self.keys, self.deps = (
            client, es, archive, audit_path, keys, deps)
        self.sid = client.post("/admin/archive/api/login", json={"token": SUP_CODE}).json()["session"]

    def write(self, when_iso, entries):
        ArchiveWriter(self.archive, self.keys, clock=FakeClock(when_iso)).append(entries)

    def lookup(self, code=CODE, start=START, end=END, reason=REASON):
        return self.client.post("/admin/archive/api/lookup", headers={SUP_HEADER: self.sid},
                                json={"code": code, "start": start, "end": end, "reason": reason})

    def state(self):
        return self.client.get("/admin/archive/api/state", headers={SUP_HEADER: self.sid}).json()

    def audit_lines(self) -> list[dict]:
        if not self.audit_path.is_file():
            return []
        return [json.loads(x) for x in self.audit_path.read_text("utf-8").splitlines() if x.strip()]


@pytest.fixture
def keys():
    return ArchiveKeys(aes=bytes.fromhex("11" * 32),
                       signing=Ed25519PrivateKey.from_private_bytes(bytes.fromhex("22" * 32)))


@pytest.fixture
def make_sup(tmp_path, keys):
    def _make(audit_path=None):
        p = tmp_path / "dlp.yaml"
        p.write_text(SOURCE, encoding="utf-8")
        store = ConfigStore(p)
        archive = tmp_path / "archive"
        archive.mkdir(exist_ok=True)
        es = FakeEs()
        audit_path = audit_path or store.dir / sup.AUDIT_FILE
        audit = sup.AuditLog(audit_path, es=es, clock=FakeClock("2026-11-02T09:30:00+08:00"))
        deps = sup.SupervisorDeps(token=SUP_CODE, archive_dir=str(archive), keys=keys, es=es, audit=audit,
                                  login_limit=RateLimit(per_minute=10))
        app = create_app(ConfigWatcher(p, interval=0), FakeSink(), store, admin_token="admin-access-code-0123456789",
                         supervisor=deps)
        app.dependency_overrides[api.client_host] = lambda: "127.0.0.1"
        return Sup(TestClient(app, base_url=BASE), es, archive, audit_path, keys, deps)
    return _make


@pytest.fixture
def sup_client(make_sup):
    return make_sup()


def rec(id_, log, when_iso):
    return Entry(id_, "record", {"log": log, "date": ts(when_iso)}, ts(when_iso))


def test_lookup_returns_originals_in_order(sup_client):
    t1, t2 = "2026-11-01T09:00:00+08:00", "2026-11-01T10:00:00+08:00"
    sup_client.write("2026-11-01T10:00:05+08:00", [rec("a2", f"{CODE} A123456789 登入", t2),
                                                    rec("a1", f"{CODE} A123456789 查詢", t1)])
    sup_client.es.hits = [("a1", ts(t1)), ("a2", ts(t2))]
    r = sup_client.lookup()
    assert r.status_code == 200
    body = r.json()
    assert [i["archive_id"] for i in body["items"]] == ["a1", "a2"]
    assert [i["status"] for i in body["items"]] == ["ok", "ok"]
    assert body["items"][0]["record"] == {"log": f"{CODE} A123456789 查詢", "date": ts(t1)}
    assert body["items"][0]["date"] == datetime.fromtimestamp(ts(t1)).astimezone().isoformat(timespec="seconds")
    assert body["count"] == 2 and body["truncated"] is False
    code, start, end, limit = sup_client.es.searches[0]
    assert code == CODE and limit == 501
    assert start == datetime.fromisoformat(START) and end == datetime.fromisoformat(END)


def test_lookup_dedupes_resent(sup_client):
    t = "2026-11-01T09:00:00+08:00"
    sup_client.write("2026-11-01T09:00:01+08:00", [rec("a1", "A123456789 第一次", t)])
    sup_client.write("2026-11-01T09:00:09+08:00", [rec("a1", "A123456789 第一次", t)])  # Fluent Bit 重送
    sup_client.es.hits = [("a1", ts(t)), ("a1", ts(t))]
    body = sup_client.lookup().json()
    assert len(body["items"]) == 1 and body["count"] == 1
    assert body["items"][0]["status"] == "ok" and "A123456789" in body["items"][0]["record"]["log"]


def test_lookup_across_midnight(sup_client):
    t1, t2 = "2026-10-31T23:59:00+08:00", "2026-11-01T00:01:00+08:00"
    sup_client.write("2026-10-31T23:59:01+08:00", [rec("a1", "A123456789 晚上", t1)])
    sup_client.write("2026-11-01T00:01:01+08:00", [rec("a2", "A123456789 凌晨", t2)])
    sup_client.es.hits = [("a1", ts(t1)), ("a2", ts(t2))]
    body = sup_client.lookup(start="2026-10-31T23:50:00+08:00", end="2026-11-01T00:10:00+08:00").json()
    assert [(i["archive_id"], i["status"]) for i in body["items"]] == [("a1", "ok"), ("a2", "ok")]
    assert body["items"][1]["record"]["log"] == "A123456789 凌晨"


def test_lookup_caps_500(sup_client):
    base = ts("2026-11-01T08:00:00+08:00")
    sup_client.es.hits = [(f"x{i}", base + i) for i in range(501)]
    body = sup_client.lookup().json()
    assert len(body["items"]) == 500 and body["count"] == 500 and body["truncated"] is True
    assert body["items"][-1]["archive_id"] == "x499"
    assert sup_client.audit_lines()[-1]["count"] == 500


def tamper_ct(path, line_no):
    lines = path.read_text("utf-8").splitlines()
    row = json.loads(lines[line_no - 1])
    ct = bytearray(base64.b64decode(row["ct"]))
    ct[0] ^= 0x01
    row["ct"] = base64.b64encode(bytes(ct)).decode("ascii")
    lines[line_no - 1] = json.dumps(row, ensure_ascii=False, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_lookup_missing_and_tampered(sup_client):
    t = "2026-11-01T09:00:00+08:00"
    sup_client.write("2026-11-01T09:00:01+08:00", [rec("a1", "A123456789", t)])
    tamper_ct(sup_client.archive / "2026-11-01.jsonl", 1)
    sup_client.es.hits = [("a1", ts(t)), ("gone", ts(t) + 1)]
    body = sup_client.lookup().json()
    assert [(i["archive_id"], i["status"], i["record"]) for i in body["items"]] == [
        ("a1", "tampered", None), ("gone", "missing", None)]
    assert "A123456789" not in json.dumps(body, ensure_ascii=False)


def test_lookup_reports_chain_status(sup_client):
    t = "2026-11-01T09:00:00+08:00"
    sup_client.write("2026-11-01T09:00:01+08:00", [rec("a1", "A123456789", t), rec("a2", "其他", t)])
    sup_client.es.hits = [("a1", ts(t))]
    chain = sup_client.lookup().json()["chain"]
    assert chain["ok"] is True and isinstance(chain["summary"], str) and chain["summary"]
    # 改封存第 2 行的一個字（不是要查的那筆）：這筆照樣解得開，但所在的鏈斷了
    path = sup_client.archive / "2026-11-01.jsonl"
    lines = path.read_text("utf-8").splitlines()
    lines[1] = lines[1].replace('"kind":"record"', '"kind":"error"', 1)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    body = sup_client.lookup().json()
    assert body["items"][0]["status"] == "ok"
    assert body["chain"]["ok"] is False and "2026-11-01.jsonl" in body["chain"]["summary"]


def test_lookup_finds_backfill_written_days_later(sup_client):
    # 閘門停了好幾天，Fluent Bit 補送：log 的 date 是 11-01，寫進的是 11-05 的日期檔
    t = "2026-11-01T09:00:00+08:00"
    sup_client.write("2026-11-01T09:00:01+08:00", [rec("a1", "當天", t)])
    sup_client.write("2026-11-05T08:00:00+08:00", [rec("late", "A123456789 補送", t), rec("x", "其他", t)])
    sup_client.es.hits = [("a1", ts(t)), ("late", ts(t))]
    body = sup_client.lookup().json()
    assert [(i["archive_id"], i["status"]) for i in body["items"]] == [("a1", "ok"), ("late", "ok")]
    assert body["items"][1]["record"]["log"] == "A123456789 補送"
    assert body["chain"]["ok"] is True
    # 補送那筆所在的 11-05 檔被改過：鏈的檢查要涵蓋到那個檔
    path = sup_client.archive / "2026-11-05.jsonl"
    lines = path.read_text("utf-8").splitlines()
    lines[1] = lines[1].replace('"kind":"record"', '"kind":"error"', 1)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    body = sup_client.lookup().json()
    assert body["items"][1]["status"] == "ok"
    assert body["chain"]["ok"] is False and "2026-11-05.jsonl" in body["chain"]["summary"]


def test_lookup_chain_when_nothing_found(sup_client):
    body = sup_client.lookup().json()
    assert body["items"] == [] and body["count"] == 0 and body["truncated"] is False
    assert body["chain"]["ok"] is True and body["chain"]["summary"]
    assert sup_client.audit_lines()[-1]["count"] == 0  # 找不到也要記


@pytest.mark.parametrize("kw, message", [
    ({"code": "XX_3f9a1c0be27d"}, sup.SUP_BAD_CODE),
    ({"code": "ID_3F9A1C0BE27D"}, sup.SUP_BAD_CODE),
    ({"code": "ID_3f9a1c0be27"}, sup.SUP_BAD_CODE),
    ({"code": "ID_3f9a1c0be27d0"}, sup.SUP_BAD_CODE),
    ({"code": " ID_3f9a1c0be27d"}, sup.SUP_BAD_CODE),
    ({"code": "PHONE_3f9a1c0be27d"}, sup.SUP_BAD_CODE),  # 手機不是假名化，沒有代號
    ({"code": "PASSWORD_3f9a1c0be27d"}, sup.SUP_BAD_CODE),
    ({"reason": "一二三四"}, sup.SUP_NEED_REASON),
    ({"reason": "  一二三四 \n "}, sup.SUP_NEED_REASON),
    ({"start": END, "end": START}, sup.SUP_BAD_RANGE),
    ({"start": START, "end": START}, sup.SUP_BAD_RANGE),
    ({"start": "昨天"}, sup.SUP_BAD_RANGE),
    ({"start": "2026-11-01T00:00:00"}, sup.SUP_BAD_RANGE),  # 沒有時區
])
def test_lookup_validation(sup_client, kw, message):
    r = sup_client.lookup(**kw)
    assert r.status_code == 422 and r.json() == {"error": message}
    assert sup_client.es.searches == [] and sup_client.audit_lines() == []


def test_lookup_validation_messages_exact():
    assert sup.SUP_BAD_CODE == "代號格式不對：請貼上 Kibana 裡看到的代號，例如 ID_3f9a1c0be27d"
    assert sup.SUP_NEED_REASON == "請寫下調閱原因（至少 5 個字）"
    assert sup.SUP_BAD_RANGE == "時間範圍不正確"
    assert sup.SUP_ES_DOWN == "Elasticsearch 連不上，暫時無法調閱"
    assert sup.SUP_AUDIT_FAILED == "無法寫入調閱紀錄，這次不顯示原文；請確認設定資料夾可以寫入"


def test_lookup_bad_body(sup_client):
    r = sup_client.client.post("/admin/archive/api/lookup", headers={SUP_HEADER: sup_client.sid},
                               json={"code": CODE, "start": START, "end": END})
    assert r.status_code == 422 and r.json() == {"error": api.BAD_BODY}


def test_lookup_needs_session(sup_client):
    r = sup_client.client.post("/admin/archive/api/lookup",
                               json={"code": CODE, "start": START, "end": END, "reason": REASON})
    assert r.status_code == 403 and r.json() == {"error": sup.SUP_NEED_LOGIN}


def test_lookup_archive_off(sup_client):
    sup_client.deps.archive_dir = None
    r = sup_client.lookup()
    assert r.status_code == 409 and r.json() == {"error": sup.SUP_ARCHIVE_OFF}
    assert sup_client.audit_lines() == []


def test_lookup_es_down(sup_client):
    sup_client.es.down = True
    r = sup_client.lookup()
    assert r.status_code == 503 and r.json() == {"error": sup.SUP_ES_DOWN}
    assert sup_client.audit_lines() == [] and not sup_client.audit_path.exists()


def test_audit_written_before_response_and_reason_redacted(sup_client):
    t = "2026-11-01T09:00:00+08:00"
    sup_client.write("2026-11-01T09:00:01+08:00", [rec("a1", "A123456789", t)])
    sup_client.es.hits = [("a1", ts(t))]
    r = sup_client.lookup(reason="王小明 A123456789 申訴")
    assert r.status_code == 200
    lines = sup_client.audit_lines()
    assert len(lines) == 1
    entry = lines[0]
    assert set(entry) == {"time", "code", "start", "end", "reason", "count"}
    assert entry["time"] == "2026-11-02T09:30:00+08:00"
    assert entry["code"] == CODE and entry["start"] == START and entry["end"] == END and entry["count"] == 1
    assert "A123456789" not in entry["reason"] and "王小明" in entry["reason"] and "申訴" in entry["reason"]
    assert "A123456789" not in sup_client.audit_path.read_text("utf-8")
    # 本機寫完再送 ES 的 audit-archive，內容一樣
    assert sup_client.es.indexed == [(sup.AUDIT_INDEX, entry)]
    assert sup.AUDIT_INDEX == "audit-archive" and sup.AUDIT_FILE == "archive-lookups.jsonl"


def test_audit_es_failure_counted_not_blocking(sup_client):
    sup_client.es.index_down = True
    t = "2026-11-01T09:00:00+08:00"
    sup_client.write("2026-11-01T09:00:01+08:00", [rec("a1", "A123456789", t)])
    sup_client.es.hits = [("a1", ts(t))]
    r = sup_client.lookup()
    assert r.status_code == 200 and r.json()["items"][0]["status"] == "ok"
    assert len(sup_client.audit_lines()) == 1 and sup_client.deps.audit.pending_es == 1


def test_audit_unwritable_no_plaintext(make_sup, tmp_path):
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    s = make_sup(audit_path=blocked)  # 紀錄路徑是資料夾，寫不進去
    t = "2026-11-01T09:00:00+08:00"
    s.write("2026-11-01T09:00:01+08:00", [rec("a1", "A123456789", t)])
    s.es.hits = [("a1", ts(t))]
    r = s.lookup()
    assert r.status_code == 503 and r.json() == {"error": sup.SUP_AUDIT_FAILED}
    assert "A123456789" not in r.text and s.es.indexed == []


def test_audit_none_fails_closed(sup_client):
    sup_client.deps.audit = None
    t = "2026-11-01T09:00:00+08:00"
    sup_client.write("2026-11-01T09:00:01+08:00", [rec("a1", "A123456789", t)])
    sup_client.es.hits = [("a1", ts(t))]
    r = sup_client.lookup()
    assert r.status_code == 503 and r.json() == {"error": sup.SUP_AUDIT_FAILED}
    assert "A123456789" not in r.text


def test_state_recent_audits(sup_client):
    assert sup_client.state()["recent"] == []
    sup_client.lookup(reason="第一次調閱原因")
    sup_client.lookup(code="ARC_0123456789ab", reason="第二次調閱原因")
    recent = sup_client.state()["recent"]
    assert [e["reason"] for e in recent] == ["第二次調閱原因", "第一次調閱原因"]
    assert recent[0]["code"] == "ARC_0123456789ab" and recent[0]["count"] == 0


def test_audit_log_recent_skips_bad_lines(tmp_path):
    path = tmp_path / "history" / sup.AUDIT_FILE
    log = sup.AuditLog(path, es=None, clock=FakeClock("2026-11-02T09:30:00+08:00"))
    assert log.recent() == []
    for i in range(3):
        log.record({"code": CODE, "start": START, "end": END, "reason": f"原因第 {i} 次", "count": i})
    with open(path, "ab") as f:
        f.write(b"{not json\n[1,2]\n")
    recent = log.recent(2)
    assert [e["count"] for e in recent] == [2, 1]
    assert recent[0]["time"] == "2026-11-02T09:30:00+08:00" and log.pending_es == 0


# EsSink.search_archive_ids


class SearchClient:
    def __init__(self, hits=None, exc=None):
        self.hits, self.exc, self.calls = hits or [], exc, []

    def search(self, **kw):
        self.calls.append(kw)
        if self.exc:
            raise self.exc
        return {"hits": {"hits": self.hits}}


def test_search_archive_ids_query_and_result():
    c = SearchClient(hits=[{"_id": "a1", "_source": {"dlp": {"archive_id": "a1"}, "date": 1.5}},
                           {"_id": "zz", "_source": {"date": 2.0}},  # 舊文件沒有封存編號，略過
                           {"_id": "a2", "_source": {"dlp": {"archive_id": "a2"}, "date": 3}}])
    start, end = datetime.fromisoformat(START), datetime.fromisoformat(END)
    out = EsSink("http://es", "logs-redacted", client=c).search_archive_ids(CODE, start, end, 501)
    assert out == [("a1", 1.5), ("a2", 3.0)]
    kw = c.calls[0]
    assert kw["index"] == "logs-redacted" and kw["size"] == 501
    assert kw["sort"] == [{"date": {"order": "asc"}}]
    assert set(kw["_source"]) == {"dlp.archive_id", "date"}
    q = kw["query"]["bool"]
    assert q["minimum_should_match"] == 1
    assert {"term": {"dlp.pseudonyms": CODE}} in q["should"]
    assert {"term": {"dlp.pseudonyms.keyword": CODE}} in q["should"]
    # ES 把 date 欄位 range 裡的數字一律當毫秒：要帶整數毫秒並寫明 epoch_millis（秒數的小數會被 ES 拒絕）
    assert {"range": {"date": {"gte": round(start.timestamp() * 1000), "lte": round(end.timestamp() * 1000),
                               "format": "epoch_millis"}}} in q["filter"]


def test_search_archive_ids_accepts_numeric_string_date():
    """儲存層（ES 的 dlp-l3 pipeline）開著時寫進去的 log，date 是一般寫法的數字字串（"1794397844.344588"），
    主管調閱照樣要有時間；不是數字的字串、布林、無限大仍回 None。"""
    c = SearchClient(hits=[{"_source": {"dlp": {"archive_id": "a1"}, "date": "1794397844.344588"}},
                           {"_source": {"dlp": {"archive_id": "a2"}, "date": "2026-11-11T00:00:00Z"}},
                           {"_source": {"dlp": {"archive_id": "a3"}, "date": True}},
                           {"_source": {"dlp": {"archive_id": "a4"}, "date": "inf"}},
                           {"_source": {"dlp": {"archive_id": "a5"}, "date": "nan"}}])
    out = EsSink("http://es", "i", client=c).search_archive_ids(
        CODE, datetime.fromisoformat(START), datetime.fromisoformat(END), 501)
    assert out == [("a1", 1794397844.344588), ("a2", None), ("a3", None), ("a4", None), ("a5", None)]


def test_search_archive_ids_error_unavailable():
    from elasticsearch import ConnectionError as EsConnErr
    c = SearchClient(exc=EsConnErr(CODE))
    with pytest.raises(SinkUnavailable) as e:
        EsSink("http://es", "i", client=c).search_archive_ids(
            CODE, datetime.fromisoformat(START), datetime.fromisoformat(END), 501)
    assert CODE not in str(e.value) and e.value.__cause__ is None


def test_lookup_prefers_record_over_earlier_error(sup_client):
    t = "2026-11-01T09:00:00+08:00"
    sup_client.write("2026-11-01T09:00:01+08:00", [Entry("a1", "error", {"error": "處理失敗", "date": ts(t)}, ts(t))])
    sup_client.write("2026-11-01T09:00:09+08:00", [rec("a1", f"{CODE} A123456789 重送成功", t)])
    sup_client.es.hits = [("a1", ts(t))]
    body = sup_client.lookup().json()
    assert body["items"][0]["status"] == "ok"
    assert body["items"][0]["record"]["log"] == f"{CODE} A123456789 重送成功"
