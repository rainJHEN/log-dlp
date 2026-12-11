"""查代號：換算紀錄（LookupLog）、次數上限（RateLimit）、可換算的類型。"""
import json
from datetime import datetime, timedelta, timezone

import pytest

from log_dlp.admin.lookup import LookupLog, RateLimit, pseudonym_types
from log_dlp.config import parse_config

TZ = timezone(timedelta(hours=8))


def fixed_clock(start=datetime(2026, 10, 24, 9, 30, tzinfo=TZ)):
    times = [start]

    def clock():
        times[0] += timedelta(seconds=1)
        return times[0]
    return clock


def test_record_appends_time_type_ok(tmp_path):
    path = tmp_path / "history" / "lookups.jsonl"
    log = LookupLog(path, clock=fixed_clock())
    log.record("tw_id", True)
    log.record("健保卡號", False)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line) for line in lines] == [
        {"time": "2026-10-24T09:30:01+08:00", "type": "tw_id", "ok": True},
        {"time": "2026-10-24T09:30:02+08:00", "type": "健保卡號", "ok": False},
    ]


def test_default_clock_has_timezone(tmp_path):
    log = LookupLog(tmp_path / "lookups.jsonl")
    log.record("tw_id", True)
    time = log.recent()[0]["time"]
    assert datetime.fromisoformat(time).tzinfo is not None


def test_recent_newest_first_limited_and_skips_bad_lines(tmp_path):
    path = tmp_path / "lookups.jsonl"
    log = LookupLog(path, clock=fixed_clock())
    for i in range(5):
        log.record("tw_id", i % 2 == 0)
    with path.open("ab") as f:
        f.write(b"not json\n{\"time\": 1}\n")
    log.record("phone", True)
    items = log.recent(3)
    assert [i["type"] for i in items] == ["phone", "tw_id", "tw_id"]
    assert items[0] == {"time": "2026-10-24T09:30:06+08:00", "type": "phone", "ok": True}
    assert len(log.recent()) == 6


def test_recent_without_file_is_empty(tmp_path):
    assert LookupLog(tmp_path / "none" / "lookups.jsonl").recent() == []


def test_record_failure_raises(tmp_path):
    blocker = tmp_path / "history"
    blocker.write_text("not a directory", encoding="utf-8")
    with pytest.raises(OSError):
        LookupLog(blocker / "lookups.jsonl").record("tw_id", True)


def test_rate_limit_sliding_window():
    now = [1000.0]
    limit = RateLimit(per_minute=3, clock=lambda: now[0])
    results = []
    for _ in range(4):
        results.append(limit.allow())
        now[0] += 10
    assert results == [True, True, True, False]  # 1000、1010、1020 通過，1030 擋下（不佔名額）
    now[0] = 1059.9
    assert limit.allow() is False
    now[0] = 1060.0  # 第一次已滿 60 秒
    assert limit.allow() is True
    assert limit.allow() is False


def test_rate_limit_default_30():
    limit = RateLimit()
    assert all(limit.allow() for _ in range(30))
    assert limit.allow() is False


NHI = ("custom:\n  - name: 健保卡號\n    pattern: 'NHI[0-9]{8}'\n    action: hmac\n    prefix: NHI_\n"
       "  - name: 沒前綴\n    pattern: 'NP[0-9]{8}'\n    action: hmac\n"
       "  - name: 留頭尾\n    pattern: 'KE[0-9]{8}'\n    action: keep_ends\n    front: 1\n    back: 1\n"
       "    prefix: KE_\n")


def test_pseudonym_types_only_effective_hmac_with_prefix():
    cfg = parse_config("builtin:\n  arc_id: mask\n  phone: {action: hmac, paused: true}\n  email: hmac\n" + NHI)
    assert pseudonym_types(cfg) == [("tw_id", "身分證"), ("email", "Email"), ("健保卡號", "健保卡號")]
    assert pseudonym_types(parse_config("")) == [("tw_id", "身分證"), ("arc_id", "居留證")]
    assert pseudonym_types(parse_config("builtin:\n  tw_id: mask\n  arc_id: mask\n")) == []


def test_rate_limit_concurrent_exactly_per_minute():
    import threading

    limit = RateLimit(per_minute=30)
    start = threading.Barrier(80)
    results = []

    def worker():
        start.wait()
        results.append(limit.allow())
    threads = [threading.Thread(target=worker) for _ in range(80)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 30 and results.count(False) == 50


def test_pseudonym_types_excludes_secrets():
    cfg = parse_config("builtin:\n  password: hmac\n  cvv: hmac\n  api_key: hmac\n  jwt: hmac\n")
    assert pseudonym_types(cfg) == [("tw_id", "身分證"), ("arc_id", "居留證")]
