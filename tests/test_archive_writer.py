import base64
import hashlib
import json
import os
from datetime import datetime, timedelta

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from log_dlp.archive import ArchiveError, ArchiveWriter, Entry, restart_chain
from log_dlp.archive.keys import ArchiveKeys
from log_dlp.archive.verify import verify
from log_dlp.archive.writer import DEDUPE_DAYS

AES_HEX = "11" * 32
SEED_HEX = "22" * 32
ZERO = "0" * 64


@pytest.fixture
def keys():
    return ArchiveKeys(aes=bytes.fromhex(AES_HEX),
                       signing=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(SEED_HEX)))


class FakeClock:
    def __init__(self, iso):
        self.now = datetime.fromisoformat(iso)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


def fixed(iso="2026-11-01T10:00:00+08:00"):
    return FakeClock(iso)


def rows(path):
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()]


def all_rows(tmp_path):
    out = []
    for p in sorted(tmp_path.glob("????-??-??.jsonl")):
        out += rows(p)
    return out


def line_hash(row):
    body = {k: v for k, v in row.items() if k != "hash"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(bytes.fromhex(row["prev"]) + canon).hexdigest()


def assert_chain(rs):
    prev = ZERO
    for i, r in enumerate(rs):
        assert r["seq"] == i and r["prev"] == prev and r["hash"] == line_hash(r)
        prev = r["hash"]


def rec(i="a1", content=None):
    return Entry(i, "record", content if content is not None else {"log": "A123456789"}, 1.0)


def test_append_writes_encrypted_chain(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed("2026-11-01T10:00:00+08:00"))
    w.append([Entry("a1", "record", {"log": "A123456789"}, 1.0)])
    line = (tmp_path / "2026-11-01.jsonl").read_text("utf-8")
    assert "A123456789" not in line and line.endswith("\n")
    row = json.loads(line)
    assert row["seq"] == 0 and row["prev"] == ZERO
    assert row["v"] == 1 and row["kind"] == "record" and row["id"] == "a1" and row["date"] == 1.0
    assert row["text"] is None and row["hash"] == line_hash(row)
    assert w.tail == (1, row["hash"])
    aad = b"log-dlp-archive-v1|a1|0"
    pt = AESGCM(keys.aes).decrypt(base64.b64decode(row["nonce"]), base64.b64decode(row["ct"]), aad)
    assert json.loads(pt) == {"log": "A123456789"}
    assert pt == json.dumps({"log": "A123456789"}, ensure_ascii=False, sort_keys=True).encode()


def test_error_entry_and_none_date(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    w.append([Entry("e1", "error", {"error": "ValueError"}, None)])
    row = rows(tmp_path / "2026-11-01.jsonl")[0]
    assert row["kind"] == "error" and row["date"] is None


def test_ciphertext_bound_to_id_and_seq(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    w.append([rec("a1"), rec("a2")])
    r0, r1 = rows(tmp_path / "2026-11-01.jsonl")
    aes = AESGCM(keys.aes)
    nonce, ct = base64.b64decode(r1["nonce"]), base64.b64decode(r1["ct"])
    assert aes.decrypt(nonce, ct, b"log-dlp-archive-v1|a2|1")
    with pytest.raises(InvalidTag):
        aes.decrypt(nonce, ct, b"log-dlp-archive-v1|a1|1")  # 換 id
    with pytest.raises(InvalidTag):
        aes.decrypt(nonce, ct, b"log-dlp-archive-v1|a2|0")  # 換位置
    assert r0["nonce"] != r1["nonce"]


def test_chain_continues_across_days(tmp_path, keys):
    clock = fixed("2026-11-01T23:59:00+08:00")
    w = ArchiveWriter(tmp_path, keys, clock=clock)
    w.append([rec("a1"), rec("a2")])
    clock.advance(120)
    w.append([rec("a3")])
    first, second = rows(tmp_path / "2026-11-01.jsonl"), rows(tmp_path / "2026-11-02.jsonl")
    assert len(first) == 2 and len(second) == 1
    assert second[0]["prev"] == first[-1]["hash"] and second[0]["seq"] == 2
    assert_chain(first + second)


def test_resume_continues_seq(tmp_path, keys):
    clock = fixed()
    ArchiveWriter(tmp_path, keys, clock=clock).append([rec("a1"), rec("a2")])
    w = ArchiveWriter(tmp_path, keys, clock=clock)
    assert w.tail[0] == 2
    w.append([rec("a3")])
    assert_chain(all_rows(tmp_path))


def test_resume_across_days_with_single_line_in_latest(tmp_path, keys):
    clock = fixed("2026-11-01T23:59:00+08:00")
    w = ArchiveWriter(tmp_path, keys, clock=clock)
    w.append([rec("a1"), rec("a2")])
    clock.advance(120)
    w.append([rec("a3")])
    w2 = ArchiveWriter(tmp_path, keys, clock=clock)
    w2.append([rec("a4")])
    assert_chain(all_rows(tmp_path))


def test_resume_truncates_partial_line(tmp_path, keys, capsys):
    clock = fixed()
    ArchiveWriter(tmp_path, keys, clock=clock).append([rec("a1"), rec("a2")])
    day = tmp_path / "2026-11-01.jsonl"
    with open(day, "ab") as f:
        f.write(b'{"v":1,"seq":2,"PARTIAL')
    w = ArchiveWriter(tmp_path, keys, clock=clock)
    text = day.read_text("utf-8")
    assert "PARTIAL" not in text and text.endswith("\n")
    rs = rows(day)
    assert len(rs) == 3 and rs[2]["kind"] == "note" and rs[2]["text"] == "truncated-partial-line"
    assert rs[2]["nonce"] is None and rs[2]["ct"] is None and rs[2]["id"] is None
    assert_chain(rs)
    out = capsys.readouterr().out
    assert "截掉" in out and "PARTIAL" not in out
    w.append([rec("a3")])
    assert_chain(rows(day))


def test_resume_truncates_partial_only_line(tmp_path, keys, capsys):
    day = tmp_path / "2026-11-01.jsonl"
    day.write_bytes(b'{"v":1,"se')
    ArchiveWriter(tmp_path, keys, clock=fixed())
    rs = rows(day)
    assert len(rs) == 1 and rs[0]["text"] == "truncated-partial-line"
    assert_chain(rs)


@pytest.mark.parametrize("which", ["last", "prev_link", "json"])
def test_resume_refuses_corrupt_last_line(tmp_path, keys, which):
    clock = fixed()
    ArchiveWriter(tmp_path, keys, clock=clock).append([rec("a1"), rec("a2")])
    day = tmp_path / "2026-11-01.jsonl"
    lines = day.read_text("utf-8").splitlines()
    if which == "last":
        r = json.loads(lines[1]); r["date"] = 2.0
        lines[1] = json.dumps(r)
    elif which == "prev_link":
        r = json.loads(lines[1]); r["prev"] = "1" * 64; r["hash"] = line_hash(r)
        lines[1] = json.dumps(r)
    else:
        lines[1] = lines[1][:-5] + "xxxx}"
    day.write_text("\n".join(lines) + "\n", "utf-8")
    with pytest.raises(ArchiveError) as e:
        ArchiveWriter(tmp_path, keys, clock=clock)
    assert "restart-chain" in str(e.value)
    assert AES_HEX not in str(e.value)


def test_restart_chain_allows_start(tmp_path, keys):
    clock = fixed()
    ArchiveWriter(tmp_path, keys, clock=clock).append([rec("a1"), rec("a2")])
    day = tmp_path / "2026-11-01.jsonl"
    lines = day.read_text("utf-8").splitlines()
    r = json.loads(lines[1]); r["date"] = 2.0
    day.write_text(lines[0] + "\n" + json.dumps(r) + "\n", "utf-8")
    with pytest.raises(ArchiveError):
        ArchiveWriter(tmp_path, keys, clock=clock)
    restart_chain(tmp_path, keys, "磁碟修復", clock=clock)
    rs = rows(day)
    note = rs[-1]
    assert note["kind"] == "note" and note["text"] == "restart-chain: 磁碟修復"
    assert note["seq"] == 2 and note["prev"] == r["hash"] and note["hash"] == line_hash(note)
    w = ArchiveWriter(tmp_path, keys, clock=clock)
    w.append([rec("a3")])
    last = rows(day)[-1]
    assert last["seq"] == 3 and last["prev"] == note["hash"]


def test_anchor_every_100(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    got = []
    for i in range(250):
        got += w.append([rec(f"a{i}")])
    anchors = rows(tmp_path / "anchors.jsonl")
    assert len(anchors) == 2 and len(got) == 2
    assert [a["seq"] for a in anchors] == [99, 199]
    assert got[0].to_json() == anchors[0]
    rs = all_rows(tmp_path)
    for a in anchors:
        assert a["v"] == 1 and a["hash"] == rs[a["seq"]]["hash"]
        assert datetime.fromisoformat(a["time"]).tzinfo is not None
        keys.public_key().verify(base64.b64decode(a["sig"]),
                                 f"log-dlp-anchor-v1|{a['seq']}|{a['hash']}".encode())
    with pytest.raises(InvalidSignature):
        keys.public_key().verify(base64.b64decode(anchors[0]["sig"]),
                                 f"log-dlp-anchor-v1|{anchors[0]['seq'] + 1}|{anchors[0]['hash']}".encode())


def test_anchor_after_60_seconds(tmp_path, keys):
    clock = fixed()
    w = ArchiveWriter(tmp_path, keys, clock=clock)
    assert w.append([rec("a1")]) == []
    clock.advance(30)
    assert w.append([rec("a2")]) == []
    clock.advance(31)
    got = w.append([rec("a3")])
    assert len(got) == 1 and got[0].seq == 2
    clock.advance(61)
    assert w.append([]) == []  # 沒有新資料不簽
    assert len(rows(tmp_path / "anchors.jsonl")) == 1


def test_anchor_timing_resumes_from_anchor_file(tmp_path, keys):
    clock = fixed()
    w = ArchiveWriter(tmp_path, keys, clock=clock)
    for i in range(100):
        w.append([rec(f"a{i}")])
    clock.advance(30)
    w2 = ArchiveWriter(tmp_path, keys, clock=clock)
    assert w2.append([rec("b")]) == []  # 距上一個錨點 30 秒、只有 1 筆
    clock.advance(31)
    assert len(w2.append([rec("c")])) == 1


def test_write_failure_keeps_tail(tmp_path, keys, monkeypatch):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    w.append([rec("a1")])
    day = tmp_path / "2026-11-01.jsonl"
    before_tail, before_size = w.tail, day.stat().st_size

    def boom(fd):
        raise OSError("disk full")

    monkeypatch.setattr(os, "fsync", boom)
    with pytest.raises(ArchiveError) as e:
        w.append([rec("a2"), rec("a3")])
    assert "A123456789" not in str(e.value) and AES_HEX not in str(e.value)
    monkeypatch.undo()
    assert w.tail == before_tail
    assert day.stat().st_size == before_size  # 寫一半的那批被截回去
    w.append([rec("a4")])
    rs = rows(day)
    assert [r["id"] for r in rs] == ["a1", "a4"]
    assert_chain(rs)


def test_duplicate_id_across_batches_skipped(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    w.append([rec("dup")])
    tail = w.tail
    w.append([rec("dup")])  # Fluent Bit 重送同一批
    assert w.tail == tail
    rs = rows(tmp_path / "2026-11-01.jsonl")
    assert [r["id"] for r in rs] == ["dup"]
    assert_chain(rs)
    assert verify(tmp_path, keys.signing.public_key()).ok


def test_duplicate_id_skipped_regardless_of_kind(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    w.append([rec("x1")])
    w.append([Entry("x1", "error", {"error": "boom"}, None), rec("x2")])
    rs = rows(tmp_path / "2026-11-01.jsonl")
    assert [(r["id"], r["kind"]) for r in rs] == [("x1", "record"), ("x2", "record")]
    assert_chain(rs)


def err(i):
    return Entry(i, "error", {"error": "boom"}, None)


def test_record_after_archived_error_is_written(tmp_path, keys):
    # 先處理失敗只封存了 error（沒有原文），重送時處理成功：原文要補進封存
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    w.append([err("x1")])
    w.append([rec("x1")])
    rs = rows(tmp_path / "2026-11-01.jsonl")
    assert [(r["id"], r["kind"]) for r in rs] == [("x1", "error"), ("x1", "record")]
    assert_chain(rs)
    w.append([rec("x1"), err("x1")])  # 已有 record：之後的 record、error 都跳過
    assert len(rows(tmp_path / "2026-11-01.jsonl")) == 2


def test_error_after_archived_record_skipped(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    w.append([rec("x1")])
    w.append([err("x1"), rec("x2")])
    rs = rows(tmp_path / "2026-11-01.jsonl")
    assert [(r["id"], r["kind"]) for r in rs] == [("x1", "record"), ("x2", "record")]
    assert_chain(rs)


def test_error_after_archived_error_skipped(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    w.append([err("x1")])
    w.append([err("x1")])
    assert [(r["id"], r["kind"]) for r in rows(tmp_path / "2026-11-01.jsonl")] == [("x1", "error")]


def test_kind_rule_within_batch(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    w.append([err("a"), err("a"), rec("a"), rec("a"), err("a"), rec("b"), err("b")])
    rs = rows(tmp_path / "2026-11-01.jsonl")
    assert [(r["id"], r["kind"]) for r in rs] == [("a", "error"), ("a", "record"), ("b", "record")]
    assert_chain(rs)


def test_kind_rule_after_restart(tmp_path, keys):
    clock = fixed("2026-11-01T10:00:00+08:00")
    ArchiveWriter(tmp_path, keys, clock=clock).append([err("e_only"), rec("has_rec")])
    clock.advance(86400)  # 11-02：前一天的種類也要讀回
    ArchiveWriter(tmp_path, keys, clock=clock).append([err("e_today"), err("has_rec")])
    w = ArchiveWriter(tmp_path, keys, clock=clock)  # 模擬閘門重啟
    w.append([err("e_only"), err("e_today"), err("has_rec"), rec("has_rec"),
              rec("e_only"), rec("e_today")])
    assert [(r["id"], r["kind"]) for r in rows(tmp_path / "2026-11-02.jsonl")] == [
        ("e_today", "error"), ("e_only", "record"), ("e_today", "record")]
    assert_chain(all_rows(tmp_path))
    assert verify(tmp_path, keys.signing.public_key()).ok


def test_duplicate_id_within_batch_written_once(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    w.append([rec("a1"), rec("dup"), rec("dup"), rec("a2")])
    rs = rows(tmp_path / "2026-11-01.jsonl")
    assert [r["id"] for r in rs] == ["a1", "dup", "a2"]
    assert_chain(rs)
    assert verify(tmp_path, keys.signing.public_key()).ok


def test_failed_batch_ids_not_remembered(tmp_path, keys, monkeypatch):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())

    def boom(fd):
        raise OSError("disk full")

    monkeypatch.setattr(os, "fsync", boom)
    with pytest.raises(ArchiveError):
        w.append([rec("a1"), rec("a2")])
    monkeypatch.undo()
    w.append([rec("a1"), rec("a2")])  # 重送：上次沒寫成，這次要寫
    rs = rows(tmp_path / "2026-11-01.jsonl")
    assert [r["id"] for r in rs] == ["a1", "a2"]
    assert_chain(rs)


def test_restart_remembers_ids_of_today_and_yesterday(tmp_path, keys):
    clock = fixed("2026-11-01T10:00:00+08:00")
    ArchiveWriter(tmp_path, keys, clock=clock).append([rec("old3")])
    clock.advance(86400)  # 11-02
    ArchiveWriter(tmp_path, keys, clock=clock).append([rec("old2")])
    clock.advance(86400)  # 11-03
    ArchiveWriter(tmp_path, keys, clock=clock).append([rec("yday")])
    clock.advance(86400)  # 11-04
    ArchiveWriter(tmp_path, keys, clock=clock).append([rec("today")])
    w = ArchiveWriter(tmp_path, keys, clock=clock)  # 模擬閘門重啟
    w.append([rec("today"), rec("yday"), rec("old2"), rec("old3")])
    assert [r["id"] for r in rows(tmp_path / "2026-11-04.jsonl")] == ["today", "old2", "old3"]
    assert_chain(all_rows(tmp_path))
    assert verify(tmp_path, keys.signing.public_key()).ok


def test_old_ids_evicted_after_day_change(tmp_path, keys):
    clock = fixed("2026-11-01T10:00:00+08:00")
    w = ArchiveWriter(tmp_path, keys, clock=clock)
    w.append([rec("d1")])
    clock.advance(86400)  # 11-02：前一天的還記得
    w.append([rec("d1"), rec("d2")])
    assert [r["id"] for r in rows(tmp_path / "2026-11-02.jsonl")] == ["d2"]
    clock.advance(86400)  # 11-03：11-01 的淘汰
    w.append([rec("d3")])
    assert w.remembered_days() == ["2026-11-02", "2026-11-03"]
    w.append([rec("d1"), rec("d2")])
    assert [r["id"] for r in rows(tmp_path / "2026-11-03.jsonl")] == ["d3", "d1"]
    assert DEDUPE_DAYS == 2


def test_bad_kind_rejected(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    with pytest.raises(ArchiveError):
        w.append([Entry("x", "note", {}, None)])
    assert w.tail == (0, ZERO)


def test_no_key_material_in_files(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    for i in range(100):
        w.append([rec(f"a{i}")])
    for p in tmp_path.iterdir():
        text = p.read_text("utf-8").lower()
        assert AES_HEX not in text and SEED_HEX not in text
        assert base64.b64encode(keys.aes).decode().lower() not in text


def test_write_failure_without_cleanup_disables_writer(tmp_path, keys, monkeypatch):
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    w.append([rec("a1")])

    def boom(*a):
        raise OSError("io")

    monkeypatch.setattr(os, "fsync", boom)
    monkeypatch.setattr(os, "ftruncate", boom)
    with pytest.raises(ArchiveError):
        w.append([rec("a2")])
    monkeypatch.undo()
    with pytest.raises(ArchiveError) as e:  # 檔尾可能留著半批，不能接著寫
        w.append([rec("a3")])
    assert "重新啟動" in str(e.value)


def test_anchor_write_failure_does_not_fail_batch(tmp_path, keys, capsys):
    clock = fixed()
    w = ArchiveWriter(tmp_path, keys, clock=clock, every=1)
    (tmp_path / "anchors.jsonl").mkdir()  # 讓錨點檔寫不進去
    assert w.append([rec("a1")]) == []
    assert w.tail[0] == 1 and "錨點" in capsys.readouterr().out
    (tmp_path / "anchors.jsonl").rmdir()
    got = w.append([rec("a2")])
    assert [a.seq for a in got] == [1]


def test_restart_chain_on_empty_dir(tmp_path, keys):
    restart_chain(tmp_path, keys, "第一次", clock=fixed())
    w = ArchiveWriter(tmp_path, keys, clock=fixed())
    assert w.tail[0] == 1


def test_resume_truncates_partial_anchor_line(tmp_path, keys, capsys):
    from log_dlp.archive.verify import verify
    clock = fixed()
    w = ArchiveWriter(tmp_path, keys, clock=clock, every=2)
    w.append([rec("a1"), rec("a2")])
    anchors = tmp_path / "anchors.jsonl"
    good = anchors.read_bytes()
    with open(anchors, "ab") as f:
        f.write(b'{"v":1,"seq":5,"PARTIAL')  # 寫錨點寫到一半被中斷
    w2 = ArchiveWriter(tmp_path, keys, clock=clock, every=2)
    assert anchors.read_bytes() == good
    out = capsys.readouterr().out
    assert "anchors.jsonl" in out and "截掉" in out and "PARTIAL" not in out
    rs = all_rows(tmp_path)
    assert rs[-1]["kind"] == "note" and rs[-1]["text"] == "truncated-partial-anchor"
    assert_chain(rs)
    w2.append([rec("a3")])
    assert_chain(all_rows(tmp_path))
    report = verify(tmp_path, keys.public_key())
    assert report.ok, report.problems


def test_resume_partial_anchor_only_line(tmp_path, keys):
    from log_dlp.archive.verify import verify
    (tmp_path / "anchors.jsonl").write_bytes(b'{"v":1,"se')
    w = ArchiveWriter(tmp_path, keys, clock=fixed(), every=1)
    assert (tmp_path / "anchors.jsonl").read_bytes() == b""
    w.append([rec("a1")])
    assert verify(tmp_path, keys.public_key()).ok


@pytest.mark.parametrize("bad_time", ["2026-11-01T10:00:00", "not-a-time"])
def test_naive_or_bad_anchor_time_does_not_break_append(tmp_path, keys, bad_time):
    clock = fixed()
    w = ArchiveWriter(tmp_path, keys, clock=clock)
    w.append([rec("a1")])
    anchors = tmp_path / "anchors.jsonl"
    anchors.write_text(json.dumps({"v": 1, "seq": 0, "hash": "0" * 64, "time": bad_time, "sig": "x"}) + "\n",
                       encoding="utf-8")
    w2 = ArchiveWriter(tmp_path, keys, clock=clock)
    clock.advance(61)
    assert len(w2.append([rec("a2")])) == 1  # 時間讀不懂就從啟動時算起，60 秒後照常簽
