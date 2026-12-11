import base64
import json
from datetime import datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from log_dlp.archive import ArchiveWriter, Entry
from log_dlp.archive.keys import ArchiveKeys
from log_dlp.archive.reader import Found, read_records


@pytest.fixture
def keys():
    return ArchiveKeys(aes=bytes.fromhex("11" * 32),
                       signing=Ed25519PrivateKey.from_private_bytes(bytes.fromhex("22" * 32)))


class FakeClock:
    def __init__(self, iso):
        self.now = datetime.fromisoformat(iso)

    def __call__(self):
        return self.now


def write_day(tmp_path, keys, day, entries):
    w = ArchiveWriter(tmp_path, keys, clock=FakeClock(f"{day}T10:00:00+08:00"))
    w.append(entries)


def rec(i, log, kind="record"):
    return Entry(i, kind, {"log": log}, 1.0)


def when(day):
    return datetime.fromisoformat(f"{day}T12:00:00+08:00")


def tamper_ct(path, line_no):
    lines = path.read_text("utf-8").splitlines()
    row = json.loads(lines[line_no - 1])
    ct = bytearray(base64.b64decode(row["ct"]))
    ct[0] ^= 0x01
    row["ct"] = base64.b64encode(bytes(ct)).decode("ascii")
    lines[line_no - 1] = json.dumps(row, ensure_ascii=False, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_read_records_decrypts(tmp_path, keys):
    write_day(tmp_path, keys, "2026-11-01",
              [rec("a1", "A123456789"), rec("a2", "身分證"), rec("e1", "x", kind="error")])
    found = read_records(tmp_path, keys, {"a2", "e1", "nope"}, when("2026-11-01"), when("2026-11-01"))
    assert set(found) == {"a2", "e1"}
    assert found["a2"] == Found(id="a2", content={"log": "身分證"}, kind="record", ok=True)
    assert found["e1"].kind == "error" and found["e1"].ok


def test_read_records_tampered_ct_not_ok(tmp_path, keys):
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "A123456789"), rec("a2", "y")])
    tamper_ct(tmp_path / "2026-11-01.jsonl", 1)
    found = read_records(tmp_path, keys, {"a1", "a2"}, when("2026-11-01"), when("2026-11-01"))
    assert found["a1"] == Found(id="a1", content=None, kind="record", ok=False)
    assert found["a2"].ok and found["a2"].content == {"log": "y"}


def test_read_records_duplicate_id_takes_first_that_decrypts(tmp_path, keys, monkeypatch):
    # 0.9.1 之前的閘門會把重送的同一份 log 再封存一次；舊封存裡同一天可能有重複編號
    from log_dlp.archive import writer
    monkeypatch.setattr(writer, "DEDUPE_DAYS", 0)
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "first")])
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "second")])
    found = read_records(tmp_path, keys, {"a1"}, when("2026-11-01"), when("2026-11-01"))
    assert found["a1"].content == {"log": "first"}
    tamper_ct(tmp_path / "2026-11-01.jsonl", 1)
    found = read_records(tmp_path, keys, {"a1"}, when("2026-11-01"), when("2026-11-01"))
    assert found["a1"].ok and found["a1"].content == {"log": "second"}


def test_read_records_scans_window_first_then_other_days(tmp_path, keys, monkeypatch):
    from log_dlp.archive import reader
    for day, i in [("2026-10-29", "d29"), ("2026-10-30", "d30"), ("2026-11-02", "d02"), ("2026-11-03", "d03")]:
        write_day(tmp_path, keys, day, [rec(i, day)])
    opened = []
    real_open = open
    monkeypatch.setattr(reader, "open", lambda p, *a, **k: (opened.append(p.name), real_open(p, *a, **k))[1],
                        raising=False)
    # 都在 [前一天, 後一天] 內找到：不必再翻其他日期檔
    found = read_records(tmp_path, keys, {"d30", "d02"}, when("2026-10-31"), when("2026-11-01"))
    assert set(found) == {"d30", "d02"}
    assert opened == ["2026-10-30.jsonl", "2026-11-02.jsonl"]
    # 範圍外的日期檔只為還沒找到的編號再翻
    opened.clear()
    found = read_records(tmp_path, keys, {"d29", "d30", "d02", "d03", "nope"},
                         when("2026-10-31"), when("2026-11-01"))
    assert set(found) == {"d29", "d30", "d02", "d03"}
    assert found["d03"].file == "2026-11-03.jsonl" and found["d29"].file == "2026-10-29.jsonl"
    assert opened[:2] == ["2026-10-30.jsonl", "2026-11-02.jsonl"]
    assert sorted(opened[2:]) == ["2026-10-29.jsonl", "2026-11-03.jsonl"]


def test_read_records_finds_backfill_days_later(tmp_path, keys):
    # 閘門停了幾天，Fluent Bit 補送的 log：date 是 11-01，卻寫在 11-05 的日期檔
    w = ArchiveWriter(tmp_path, keys, clock=FakeClock("2026-11-05T10:00:00+08:00"))
    w.append([Entry("late", "record", {"log": "補送"}, when("2026-11-01").timestamp())])
    found = read_records(tmp_path, keys, {"late"}, when("2026-11-01") - timedelta(hours=1), when("2026-11-01"))
    assert found["late"].ok and found["late"].content == {"log": "補送"}
    assert found["late"].file == "2026-11-05.jsonl"


def test_read_records_wrong_key_not_ok(tmp_path, keys):
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "x")])
    other = ArchiveKeys(aes=bytes.fromhex("33" * 32), signing=keys.signing)
    found = read_records(tmp_path, other, {"a1"}, when("2026-11-01") - timedelta(hours=1), when("2026-11-01"))
    assert found["a1"].ok is False and found["a1"].content is None


def test_read_records_tampered_in_window_uses_resent_copy_later(tmp_path, keys):
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "first")])
    write_day(tmp_path, keys, "2026-11-06", [rec("a1", "resent")])
    tamper_ct(tmp_path / "2026-11-01.jsonl", 1)
    found = read_records(tmp_path, keys, {"a1"}, when("2026-11-01"), when("2026-11-01"))
    assert found["a1"].ok and found["a1"].content == {"log": "resent"} and found["a1"].file == "2026-11-06.jsonl"


def test_read_records_prefers_record_over_earlier_error(tmp_path, keys):
    # 先處理失敗只封存了 error（沒有原文），重送時才補進 record：調閱要看到 record
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "meta", kind="error")])
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "原文")])
    found = read_records(tmp_path, keys, {"a1"}, when("2026-11-01"), when("2026-11-01"))
    assert found["a1"].ok and found["a1"].kind == "record" and found["a1"].content == {"log": "原文"}


def test_read_records_prefers_record_in_other_day(tmp_path, keys):
    # error 在查詢範圍內、record 在範圍外的日期檔：仍要翻出 record
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "meta", kind="error")])
    write_day(tmp_path, keys, "2026-11-06", [rec("a1", "原文")])
    found = read_records(tmp_path, keys, {"a1"}, when("2026-11-01"), when("2026-11-01"))
    assert found["a1"].kind == "record" and found["a1"].content == {"log": "原文"}
    assert found["a1"].file == "2026-11-06.jsonl"


def test_read_records_record_wins_even_if_error_decrypts_and_record_first(tmp_path, keys):
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "原文"), rec("a1", "meta", kind="error")])
    found = read_records(tmp_path, keys, {"a1"}, when("2026-11-01"), when("2026-11-01"))
    assert found["a1"].kind == "record" and found["a1"].content == {"log": "原文"}


def test_read_records_error_only_returns_first_that_decrypts(tmp_path, keys, monkeypatch):
    from log_dlp.archive import writer
    monkeypatch.setattr(writer, "DEDUPE_DAYS", 0)  # 舊封存可能有重複的 error
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "e1", kind="error")])
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "e2", kind="error")])
    found = read_records(tmp_path, keys, {"a1"}, when("2026-11-01"), when("2026-11-01"))
    assert found["a1"].ok and found["a1"].kind == "error" and found["a1"].content == {"log": "e1"}
    tamper_ct(tmp_path / "2026-11-01.jsonl", 1)
    found = read_records(tmp_path, keys, {"a1"}, when("2026-11-01"), when("2026-11-01"))
    assert found["a1"].ok and found["a1"].kind == "error" and found["a1"].content == {"log": "e2"}


def test_read_records_tampered_record_falls_back_to_error(tmp_path, keys):
    # 唯一的 record 解不開：有解得開的 error 就回 error（ok），不回壞掉的 record
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "meta", kind="error")])
    write_day(tmp_path, keys, "2026-11-01", [rec("a1", "原文")])
    tamper_ct(tmp_path / "2026-11-01.jsonl", 2)
    found = read_records(tmp_path, keys, {"a1"}, when("2026-11-01"), when("2026-11-01"))
    assert found["a1"].ok and found["a1"].kind == "error"
