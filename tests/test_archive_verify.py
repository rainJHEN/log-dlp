import base64
import json
from datetime import date, datetime

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from log_dlp.archive import ArchiveWriter, Entry, restart_chain
from log_dlp.archive.keys import ArchiveKeys
from log_dlp.archive.verify import verify

DAYS = ("2026-10-31", "2026-11-01", "2026-11-02")


@pytest.fixture
def keys():
    return ArchiveKeys(aes=bytes.fromhex("11" * 32),
                       signing=Ed25519PrivateKey.from_private_bytes(bytes.fromhex("22" * 32)))


class FakeClock:
    def __init__(self, iso):
        self.now = datetime.fromisoformat(iso)

    def __call__(self):
        return self.now


def build(tmp_path, keys, *, every=5, per_day=4, days=DAYS):
    """每天 per_day 筆、一次寫一筆；回傳全部 id（依序）。seq 0～3 在第一天，4～7 第二天，以此類推。"""
    clock = FakeClock(f"{days[0]}T10:00:00+08:00")
    w = ArchiveWriter(tmp_path, keys, clock=clock, every=every, seconds=10**9)
    ids, n = [], 0
    for day in days:
        clock.now = datetime.fromisoformat(f"{day}T10:00:00+08:00")
        for _ in range(per_day):
            ids.append(f"id{n}")
            w.append([Entry(f"id{n}", "record", {"log": f"x{n}"}, 1_793_500_000.0 + n)])
            n += 1
    return ids


def lines(path):
    return path.read_text("utf-8").splitlines()


def save(path, ls):
    path.write_text("".join(x + "\n" for x in ls), encoding="utf-8")


def test_verify_clean(tmp_path, keys):
    build(tmp_path, keys)  # 12 筆，錨點在 seq 4、9
    r = verify(tmp_path, keys.public_key())
    assert r.ok and r.problems == [] and r.breaks == []
    assert r.count == 12 and r.unanchored == 2 and r.es_checked is False
    assert r.first_time == datetime.fromtimestamp(1_793_500_000.0).astimezone().isoformat(timespec="seconds")
    assert r.last_time == datetime.fromtimestamp(1_793_500_011.0).astimezone().isoformat(timespec="seconds")


def test_verify_empty_dir(tmp_path, keys):
    r = verify(tmp_path, keys.public_key())
    assert r.ok and r.count == 0 and r.first_time is None and r.unanchored == 0


def _flip_ct(ls, i):
    row = json.loads(ls[i])
    ct = bytearray(base64.b64decode(row["ct"]))
    ct[0] ^= 0x01
    row["ct"] = base64.b64encode(bytes(ct)).decode("ascii")
    ls[i] = json.dumps(row, ensure_ascii=False, separators=(",", ":"))


@pytest.mark.parametrize("attack", ["flip_byte", "delete_line", "swap_lines", "delete_file"])
def test_verify_detects(tmp_path, keys, attack):
    build(tmp_path, keys)
    mid = tmp_path / "2026-11-01.jsonl"  # seq 4～7
    ls = lines(mid)
    if attack == "flip_byte":
        _flip_ct(ls, 1)
        save(mid, ls)
        want = ("2026-11-01.jsonl", 2, "雜湊不符")
    elif attack == "delete_line":
        del ls[1]
        save(mid, ls)
        want = ("2026-11-01.jsonl", 2, "少了 seq 5")
    elif attack == "swap_lines":
        ls[1], ls[2] = ls[2], ls[1]
        save(mid, ls)
        want = ("2026-11-01.jsonl", 2, "少了 seq 5")
    else:
        mid.unlink()
        want = ("2026-11-02.jsonl", 1, "2026-11-01")
    r = verify(tmp_path, keys.public_key())
    assert r.ok is False
    p = r.problems[0]
    assert (p.file, p.line) == want[:2]
    assert want[0] in p.message and want[2] in p.message


def test_verify_detects_deleted_tail_with_anchors(tmp_path, keys):
    build(tmp_path, keys, every=4)  # 錨點在 seq 3、7、11
    anchors_path = tmp_path / "anchors.jsonl"
    es_anchors = [json.loads(x) for x in lines(anchors_path)]
    assert [a["seq"] for a in es_anchors] == [3, 7, 11]
    (tmp_path / "2026-11-02.jsonl").unlink()
    save(anchors_path, lines(anchors_path)[:2])
    assert verify(tmp_path, keys.public_key()).ok  # 只看本機抓不到
    r = verify(tmp_path, keys.public_key(), es_anchors=es_anchors)
    assert r.ok is False and r.es_checked
    assert any("11" in p.message and "ES" in p.message for p in r.problems)


def test_verify_detects_tail_after_last_anchor(tmp_path, keys):
    ids = build(tmp_path, keys, every=9)  # 錨點只在 seq 8；seq 9～11 未錨定
    assert verify(tmp_path, keys.public_key()).unanchored == 3
    last = tmp_path / "2026-11-02.jsonl"
    save(last, lines(last)[:-3])
    assert verify(tmp_path, keys.public_key()).ok  # 只看本機抓不到
    r = verify(tmp_path, keys.public_key(), es_ids=set(ids))
    assert r.ok is False and r.es_checked
    msg = r.problems[0].message
    assert "ES 有 3 筆" in msg and "id9" in msg and "id11" in msg


def test_verify_es_ids_lists_at_most_10(tmp_path, keys):
    build(tmp_path, keys)
    extra = {f"zz{i:02d}" for i in range(15)}
    r = verify(tmp_path, keys.public_key(), es_ids=extra | {"id0"})
    msg = r.problems[0].message
    assert "ES 有 15 筆" in msg and sum(x in msg for x in extra) == 10


def test_verify_reports_restart_as_break(tmp_path, keys):
    build(tmp_path, keys, days=DAYS[:1])
    restart_chain(tmp_path, keys, "硬碟壞過，從這裡重來", clock=FakeClock("2026-10-31T11:00:00+08:00"))
    w = ArchiveWriter(tmp_path, keys, clock=FakeClock("2026-10-31T12:00:00+08:00"))
    w.append([Entry("after", "record", {"log": "y"}, 1.0)])
    r = verify(tmp_path, keys.public_key())
    assert r.ok and r.problems == [] and r.count == 5
    assert len(r.breaks) == 1
    b = r.breaks[0]
    assert (b.file, b.line) == ("2026-10-31.jsonl", 5) and "硬碟壞過" in b.message


def test_verify_problem_before_restart_still_counts(tmp_path, keys):
    build(tmp_path, keys, days=DAYS[:1])
    f = tmp_path / "2026-10-31.jsonl"
    ls = lines(f)
    _flip_ct(ls, 3)  # 最後一行被改，閘門會拒絕啟動，於是開新鏈
    save(f, ls)
    restart_chain(tmp_path, keys, "最後一行壞了", clock=FakeClock("2026-10-31T11:00:00+08:00"))
    r = verify(tmp_path, keys.public_key())
    assert r.ok is False and len(r.breaks) == 1
    assert [(p.file, p.line) for p in r.problems] == [("2026-10-31.jsonl", 4)]


def test_verify_duplicate_ids_are_fine(tmp_path, keys):
    w = ArchiveWriter(tmp_path, keys, clock=FakeClock("2026-11-01T10:00:00+08:00"))
    w.append([Entry("same", "record", {"log": "x"}, 1.0)])
    w.append([Entry("same", "record", {"log": "x"}, 1.0)])
    assert verify(tmp_path, keys.public_key()).ok


def test_verify_forged_anchor_sig(tmp_path, keys):
    build(tmp_path, keys)
    path = tmp_path / "anchors.jsonl"
    ls = lines(path)
    a = json.loads(ls[0])
    forger = Ed25519PrivateKey.from_private_bytes(bytes.fromhex("44" * 32))
    a["sig"] = base64.b64encode(forger.sign(f"log-dlp-anchor-v1|{a['seq']}|{a['hash']}".encode())).decode()
    ls[0] = json.dumps(a)
    save(path, ls)
    r = verify(tmp_path, keys.public_key())
    assert r.ok is False
    p = r.problems[0]
    assert (p.file, p.line) == ("anchors.jsonl", 1) and "簽章" in p.message


def test_verify_anchor_hash_mismatch(tmp_path, keys):
    build(tmp_path, keys)
    path = tmp_path / "anchors.jsonl"
    ls = lines(path)
    a = json.loads(ls[1])
    a["hash"] = "ab" * 32
    a["sig"] = base64.b64encode(keys.signing.sign(f"log-dlp-anchor-v1|{a['seq']}|{a['hash']}".encode())).decode()
    ls[1] = json.dumps(a)
    save(path, ls)
    r = verify(tmp_path, keys.public_key())
    assert r.ok is False and (r.problems[0].file, r.problems[0].line) == ("anchors.jsonl", 2)
    assert r.unanchored == 7  # 第二個錨點不算數，最後一個有效錨點是 seq 4


def test_verify_range_limits_report_but_chain_from_start(tmp_path, keys):
    build(tmp_path, keys)
    (tmp_path / "2026-11-01.jsonl").unlink()
    early = verify(tmp_path, keys.public_key(), start=date(2026, 10, 31), end=date(2026, 10, 31))
    assert early.count == 4 and [p for p in early.problems if p.file.endswith(".jsonl") and p.file != "anchors.jsonl"] == []
    late = verify(tmp_path, keys.public_key(), start=date(2026, 11, 2))
    assert late.ok is False and late.count == 4
    assert late.problems[0].file == "2026-11-02.jsonl"


# ---- 三道檢查各自的數字與「哪一道抓到」 -------------------------------------------------

def test_verify_counts_for_each_check(tmp_path, keys):
    ids = build(tmp_path, keys)  # 12 筆，每 5 筆一個錨點：seq 4、9
    r = verify(tmp_path, keys.public_key())
    assert r.anchors == 2 and r.es_anchor_count is None and r.es_id_count is None
    es_anchors = [json.loads(x) for x in lines(tmp_path / "anchors.jsonl")]
    r = verify(tmp_path, keys.public_key(), es_anchors=es_anchors, es_ids=set(ids))
    assert r.ok and r.anchors == 2 and r.es_anchor_count == 2 and r.es_id_count == 12


def test_problem_says_which_check_caught_it(tmp_path, keys):
    ids = build(tmp_path, keys, every=9)
    day = tmp_path / "2026-11-01.jsonl"
    ls = lines(day)
    _flip_ct(ls, 1)
    save(day, ls)
    assert [p.check for p in verify(tmp_path, keys.public_key()).problems] == ["chain"]

    path = tmp_path / "anchors.jsonl"
    a = json.loads(lines(path)[0])
    a["sig"] = base64.b64encode(b"x" * 64).decode()
    save(path, [json.dumps(a)])
    r = verify(tmp_path, keys.public_key(), es_ids=set(ids) | {"gone"})
    assert {p.check for p in r.problems} == {"chain", "signature", "es"}
