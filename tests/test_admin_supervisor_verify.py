"""主管頁的封存完整性檢查（POST /admin/archive/api/verify）與 EsSink 讀錨點、封存編號。"""
import base64
import json
from datetime import date, datetime, time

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
DAY = "2026-11-01.jsonl"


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
    """假 ES：anchors()／archive_ids() 回事先給的內容；down 時丟 SinkUnavailable。"""

    def __init__(self):
        self.anchor_docs: list[dict] = []
        self.ids: set[str] | None = set()
        self.down = False
        self.ids_down = False  # 只有讀封存編號失敗（錨點讀得到）
        self.id_calls: list[tuple] = []
        self.indexed: list = []

    def anchors(self):
        if self.down:
            raise SinkUnavailable("ES 無法查詢（ConnectionError）")
        return list(self.anchor_docs)

    def archive_ids(self, start, end):
        self.id_calls.append((start, end))
        if self.down or self.ids_down:
            raise SinkUnavailable("ES 無法查詢（ConnectionError）")
        return None if self.ids is None else set(self.ids)

    def index_one(self, index, doc, doc_id=None):
        self.indexed.append((index, doc))


class Sup:
    def __init__(self, client, es, archive, audit_path, keys, deps):
        self.client, self.es, self.archive, self.audit_path, self.keys, self.deps = (
            client, es, archive, audit_path, keys, deps)
        self.sid = client.post("/admin/archive/api/login", json={"token": SUP_CODE}).json()["session"]

    def write(self, when_iso, entries, every=100):
        """寫進封存；寫出的錨點同步放進假 ES（和閘門送 archive-anchors 一樣）。"""
        anchors = ArchiveWriter(self.archive, self.keys, clock=FakeClock(when_iso), every=every).append(entries)
        self.es.anchor_docs.extend(a.to_json() for a in anchors)
        self.es.ids |= {e.id for e in entries}

    def verify(self, body=None, session=True):
        headers = {SUP_HEADER: self.sid} if session else {}
        return self.client.post("/admin/archive/api/verify", headers=headers, json={} if body is None else body)


@pytest.fixture
def keys():
    return ArchiveKeys(aes=bytes.fromhex("11" * 32),
                       signing=Ed25519PrivateKey.from_private_bytes(bytes.fromhex("22" * 32)))


@pytest.fixture
def sup_client(tmp_path, keys):
    p = tmp_path / "dlp.yaml"
    p.write_text(SOURCE, encoding="utf-8")
    store = ConfigStore(p)
    archive = tmp_path / "archive"
    archive.mkdir()
    es = FakeEs()
    audit_path = store.dir / sup.AUDIT_FILE
    audit = sup.AuditLog(audit_path, es=es)
    deps = sup.SupervisorDeps(token=SUP_CODE, archive_dir=str(archive), keys=keys, es=es, audit=audit,
                              login_limit=RateLimit(per_minute=10))
    app = create_app(ConfigWatcher(p, interval=0), FakeSink(), store, admin_token="admin-access-code-0123456789",
                     supervisor=deps)
    app.dependency_overrides[api.client_host] = lambda: "127.0.0.1"
    return Sup(TestClient(app, base_url=BASE), es, archive, audit_path, keys, deps)


def rec(id_, log, when_iso):
    return Entry(id_, "record", {"log": log, "date": ts(when_iso)}, ts(when_iso))


T1, T2 = "2026-11-01T09:00:00+08:00", "2026-11-01T18:30:00+08:00"


def short(iso: str) -> str:
    return datetime.fromtimestamp(ts(iso)).astimezone().strftime("%Y-%m-%d %H:%M")


def test_verify_clean_summary(sup_client):
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "A123456789 登入", T1), rec("a2", "查詢", T2)], every=1)
    sup_client.write("2026-11-01T18:30:09+08:00", [rec("a3", "登出", T2)])  # 不到 100 筆、不到 60 秒：尚未簽章
    r = sup_client.verify()
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["count"] == 3 and body["problems"] == [] and body["breaks"] == []
    assert body["es_checked"] is True and body["unanchored"] == 1
    assert body["summary"] == f"{short(T1)}～{short(T2)} 共 3 筆：鏈完整、簽章正確；最後 1 筆尚未簽章"
    assert "A123456789" not in r.text  # 只看密文，不解密
    assert not sup_client.audit_path.exists()  # 檢查不寫調閱紀錄
    assert sup_client.es.id_calls == [(None, None)]


def test_verify_all_signed_and_thousands(sup_client):
    entries = [rec(f"x{i}", "x", T1) for i in range(1234)]
    sup_client.write("2026-11-01T09:00:05+08:00", entries, every=1)
    body = sup_client.verify().json()
    assert body["summary"] == f"{short(T1)}～{short(T1)} 共 1,234 筆：鏈完整、簽章正確"


def test_verify_empty(sup_client):
    body = sup_client.verify().json()
    assert body["ok"] is True and body["count"] == 0
    assert body["summary"] == "這段範圍沒有封存紀錄"


def tamper_ct(path, line_no):
    lines = path.read_text("utf-8").splitlines()
    row = json.loads(lines[line_no - 1])
    ct = bytearray(base64.b64decode(row["ct"]))
    ct[0] ^= 0x01
    row["ct"] = base64.b64encode(bytes(ct)).decode("ascii")
    lines[line_no - 1] = json.dumps(row, ensure_ascii=False, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_verify_problem_listed(sup_client):
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1), rec("a2", "y", T2)], every=1)
    tamper_ct(sup_client.archive / DAY, 2)
    body = sup_client.verify().json()
    assert body["ok"] is False
    assert {"file": DAY, "line": 2} in [{"file": p["file"], "line": p["line"]} for p in body["problems"]]
    assert all(DAY in p["message"] or p["file"] != DAY for p in body["problems"])
    n = len(body["problems"])
    assert body["summary"].endswith(f"發現 {n} 個問題")


def test_verify_es_has_ids_missing_locally(sup_client):
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1)], every=1)
    sup_client.es.ids.add("gone")
    body = sup_client.verify().json()
    assert body["ok"] is False and body["es_checked"] is True
    assert any(p["file"] == "ES" and "gone" in p["message"] for p in body["problems"])


def test_verify_es_down_still_checks(sup_client):
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1)], every=1)
    sup_client.es.down = True
    r = sup_client.verify()
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["count"] == 1 and body["es_checked"] is False
    assert body["summary"].endswith("（沒有和 Elasticsearch 對照）")
    tamper_ct(sup_client.archive / DAY, 1)
    body = sup_client.verify().json()
    assert body["ok"] is False and body["es_checked"] is False
    assert body["summary"].endswith("（沒有和 Elasticsearch 對照）")


def test_verify_without_es(sup_client):
    sup_client.deps.es = None
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1)], every=1)
    body = sup_client.verify().json()
    assert body["ok"] is True and body["es_checked"] is False
    assert body["summary"].endswith("（沒有和 Elasticsearch 對照）")


def test_verify_too_many_es_ids(sup_client):
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1)], every=1)
    sup_client.es.ids = None  # 超過上限
    body = sup_client.verify().json()
    assert body["ok"] is True and body["es_checked"] is True  # 錨點仍有對照
    assert body["summary"].endswith(sup.VERIFY_TOO_MANY)
    assert "200,000" in sup.VERIFY_TOO_MANY


def test_verify_keeps_anchor_check_when_ids_fail(sup_client):
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1)], every=1)
    sup_client.es.ids_down = True
    body = sup_client.verify().json()
    assert body["ok"] is True and body["es_checked"] is True
    assert body["summary"].endswith(sup.VERIFY_IDS_FAILED)
    # 錨點照樣和 ES 對照：ES 有本機沒有的簽章要抓得到
    sup_client.es.anchor_docs.append({"v": 1, "seq": 99, "hash": "0" * 64, "time": T2, "sig": "x"})
    body = sup_client.verify().json()
    assert body["ok"] is False and any(p["file"] == "ES" for p in body["problems"])
    assert body["summary"].endswith(sup.VERIFY_IDS_FAILED)


def test_verify_date_range(sup_client):
    sup_client.write("2026-10-31T12:00:05+08:00", [rec("b1", "x", "2026-10-31T12:00:00+08:00")], every=1)
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1)], every=1)
    body = sup_client.verify({"start": "2026-11-01", "end": "2026-11-01"}).json()
    assert body["ok"] is True and body["count"] == 1
    start, end = sup_client.es.id_calls[-1]
    assert start == datetime.combine(date(2026, 11, 1), time.min).astimezone()
    assert end == datetime.combine(date(2026, 11, 2), time.min).astimezone()
    body = sup_client.verify({"start": "2026-10-31"}).json()
    assert body["count"] == 2 and sup_client.es.id_calls[-1][1] is None
    body = sup_client.verify({"start": "", "end": None}).json()
    assert body["count"] == 2 and sup_client.es.id_calls[-1] == (None, None)


@pytest.mark.parametrize("body", [
    {"start": "2026-11-02", "end": "2026-11-01"},
    {"start": "昨天"},
    {"end": "2026/11/01"},
    {"start": "2026-11-01T00:00:00+08:00"},
    {"start": 20261101},
])
def test_verify_bad_range(sup_client, body):
    r = sup_client.verify(body)
    assert r.status_code == 422 and r.json() == {"error": sup.SUP_BAD_RANGE}


def test_verify_needs_session_and_archive(sup_client):
    r = sup_client.verify(session=False)
    assert r.status_code == 403 and r.json() == {"error": sup.SUP_NEED_LOGIN}
    sup_client.deps.archive_dir = None
    r = sup_client.verify()
    assert r.status_code == 409 and r.json() == {"error": sup.SUP_ARCHIVE_OFF}


def test_state_reports_audit_pending_es(sup_client):
    state = sup_client.client.get("/admin/archive/api/state", headers={SUP_HEADER: sup_client.sid}).json()
    assert state["audit_pending_es"] == 0
    sup_client.deps.audit.pending_es = 3
    state = sup_client.client.get("/admin/archive/api/state", headers={SUP_HEADER: sup_client.sid}).json()
    assert state["audit_pending_es"] == 3


# ---- EsSink.anchors／archive_ids -------------------------------------------------------------

def bad_request(text):
    from elastic_transport import ApiResponseMeta, HttpHeaders, NodeConfig
    from elasticsearch import BadRequestError
    meta = ApiResponseMeta(status=400, http_version="1.1", headers=HttpHeaders(), duration=0.0,
                           node=NodeConfig("http", "es", 9200))
    return BadRequestError(text, meta=meta, body={"error": text})


class PagingClient:
    """假的 Elasticsearch client：search 依 search_after 分頁回 docs；可以讓它丟例外。
    text_fields 是被動態定成 text 的欄位：依它排序時和真的 ES 一樣回 400。
    point-in-time：open 回 pit-1，之後每次 search 換一個新編號（真的 ES 也可能這樣），close 記下關掉的編號。"""

    def __init__(self, docs, exc=None, text_fields=()):
        self.docs, self.exc, self.text_fields, self.calls = docs, exc, set(text_fields), []
        self.opened, self.closed = [], []

    def open_point_in_time(self, **kw):
        if self.exc:
            raise self.exc
        self.opened.append(kw)
        return {"id": "pit-1"}

    def close_point_in_time(self, **kw):
        self.closed.append(kw["id"])
        return {"succeeded": True}

    def search(self, **kw):
        self.calls.append(dict(kw, pit=dict(kw["pit"]) if "pit" in kw else None))
        if self.exc:
            raise self.exc
        for key in kw.get("sort", []):
            field = next(iter(key)) if isinstance(key, dict) else key
            if field in self.text_fields:
                raise bad_request(f"Text fields are not optimised for operations that require per-document "
                                  f"field data like aggregations and sorting: {field}")
        if "pit" in kw:
            assert "index" not in kw  # 帶 point-in-time 時 ES 不收 index
        after = kw.get("search_after")
        rows = [d for d in self.docs if after is None or d["sort"] > after]
        resp = {"hits": {"hits": rows[:kw["size"]]}}
        if "pit" in kw:
            resp["pit_id"] = f"pit-{len(self.calls) + 1}"
        return resp


def test_anchors_pages_through_all():
    docs = [{"_source": {"seq": i, "hash": "h"}, "sort": [i]} for i in range(5)]
    c = PagingClient(docs)
    out = EsSink("http://es", "logs-redacted", client=c, page_size=2).anchors()
    assert [a["seq"] for a in out] == [0, 1, 2, 3, 4]
    assert c.calls[0]["index"] == "archive-anchors" and c.calls[0]["ignore_unavailable"] is True
    assert len(c.calls) == 3


def id_docs(n):
    docs = [{"_source": {"dlp": {"archive_id": f"id{i}"}}, "sort": [i]} for i in range(n)]
    docs.append({"_source": {"dlp": {}}, "sort": [n + 10]})  # 沒有封存編號的略過
    return docs


def test_archive_ids_range_and_cap():
    c = PagingClient(id_docs(5))
    s = EsSink("http://es", "logs-redacted", client=c, page_size=2)
    start = datetime.fromisoformat("2026-11-01T00:00:00+08:00")
    end = datetime.fromisoformat("2026-11-02T00:00:00+08:00")
    assert s.archive_ids(start, end) == {f"id{i}" for i in range(5)}
    assert c.opened[0]["index"] == "logs-redacted"
    q = json.dumps(c.calls[0]["query"])
    assert "dlp.archive_id" in q
    # ES 把 date 欄位 range 裡的數字一律當毫秒：要帶整數毫秒並寫明 epoch_millis
    assert {"range": {"date": {"gte": round(start.timestamp() * 1000), "lt": round(end.timestamp() * 1000),
                               "format": "epoch_millis"}}} in c.calls[0]["query"]["bool"]["filter"]
    # 分頁時改用 ES 給的新 point-in-time 編號，最後關掉的也是最新那個
    assert [call["pit"]["id"] for call in c.calls] == ["pit-1", "pit-2", "pit-3", "pit-4"]
    assert c.closed == ["pit-5"]
    s.archive_ids(None, None)
    assert "range" not in json.dumps(c.calls[-1]["query"])
    capped = PagingClient(id_docs(5))
    assert EsSink("http://es", "i", client=capped, page_size=2, max_ids=4).archive_ids(None, None) is None
    assert len(capped.closed) == 1  # 超過上限提早結束也要關掉 point-in-time
    assert sup.MAX_ES_IDS == 200_000 and EsSink("http://es", "i", client=c).max_ids == 200_000


def test_archive_ids_old_index_maps_archive_id_as_text():
    """template 之前建立的 index 把 dlp.archive_id 動態定成 text（＋.keyword）：依它排序會 400，仍要比得到。"""
    c = PagingClient(id_docs(3), text_fields={"dlp.archive_id", "date"})
    assert EsSink("http://es", "logs-redacted", client=c, page_size=2).archive_ids(None, None) == {"id0", "id1", "id2"}


def test_archive_ids_and_anchors_unavailable():
    from elasticsearch import ConnectionError as EsConnErr
    for call in (lambda s: s.anchors(), lambda s: s.archive_ids(None, None)):
        with pytest.raises(SinkUnavailable) as e:
            call(EsSink("http://es", "i", client=PagingClient([], exc=EsConnErr("A123456789"))))
        assert "A123456789" not in str(e.value)


# ---- 結果分成三道檢查，畫面照這個列出來 --------------------------------------------------

def checks(body):
    assert [c["key"] for c in body["checks"]] == ["chain", "signature", "es"]
    return {c["key"]: c for c in body["checks"]}


def test_verify_checks_clean(sup_client):
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1), rec("a2", "y", T2)], every=1)
    sup_client.write("2026-11-01T18:30:09+08:00", [rec("a3", "z", T2)])  # 尚未簽章
    c = checks(sup_client.verify().json())
    assert [c[k]["status"] for k in ("chain", "signature", "es")] == ["ok", "ok", "ok"]
    assert c["chain"]["title"] == "① 逐筆重算指紋" and "3 筆" in c["chain"]["detail"]
    assert c["signature"]["title"] == "② 驗證簽章" and "1 個章" in c["signature"]["detail"]  # 一次寫一批只蓋一個章
    assert "最後 1 筆" in c["signature"]["detail"]
    assert c["es"]["title"] == "③ 跟 Elasticsearch 對照"
    assert "1 個章" in c["es"]["detail"] and "3 筆" in c["es"]["detail"]
    assert all(c[k]["problems"] == 0 for k in c)


def test_verify_checks_point_at_the_one_that_caught_it(sup_client):
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1), rec("a2", "y", T2)], every=1)
    tamper_ct(sup_client.archive / DAY, 2)
    body = sup_client.verify().json()
    c = checks(body)
    assert c["chain"]["status"] == "fail" and c["chain"]["problems"] >= 1
    assert "發現" in c["chain"]["detail"]
    assert all(p["check"] in ("chain", "signature", "es") for p in body["problems"])
    assert sum(c[k]["problems"] for k in c) == len(body["problems"])


def test_verify_checks_es_missing_is_es(sup_client):
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1)], every=1)
    sup_client.es.ids.add("gone")
    c = checks(sup_client.verify().json())
    assert (c["chain"]["status"], c["signature"]["status"], c["es"]["status"]) == ("ok", "ok", "fail")


def test_verify_checks_es_partial_or_skipped(sup_client):
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1)], every=1)
    sup_client.es.ids = None  # 超過上限
    c = checks(sup_client.verify().json())
    assert c["es"]["status"] == "partial" and "200,000" in c["es"]["detail"] and "縮小日期範圍" in c["es"]["detail"]
    sup_client.es.ids, sup_client.es.ids_down = set(), True
    assert checks(sup_client.verify().json())["es"]["status"] == "partial"
    sup_client.es.down = True
    c = checks(sup_client.verify().json())
    assert c["es"]["status"] == "skip" and "連不上" in c["es"]["detail"]
    sup_client.deps.es = None
    assert checks(sup_client.verify().json())["es"]["status"] == "skip"


def test_verify_checks_nothing_signed_yet(sup_client):
    sup_client.write("2026-11-01T18:30:05+08:00", [rec("a1", "x", T1)])  # 不到 100 筆、不到 60 秒
    c = checks(sup_client.verify().json())
    assert c["signature"]["status"] == "skip" and "還沒蓋過章" in c["signature"]["detail"]


def test_verify_checks_empty(sup_client):
    c = checks(sup_client.verify().json())
    assert c["chain"]["status"] == "skip"
