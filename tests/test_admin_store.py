import json
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from log_dlp.admin.store import Conflict, ConfigStore, StoreUnavailable, VersionInfo
from log_dlp.config import ConfigError
from log_dlp.watcher import ConfigWatcher

ORIGINAL = "# 人工寫的註解\nbuiltin:\n  ip: report\n"
TZ = timezone(timedelta(hours=8))


class Clock:
    def __init__(self):
        self.t = datetime(2026, 10, 23, 9, 0, 0, tzinfo=TZ)

    def __call__(self):
        self.t += timedelta(minutes=1)
        return self.t


def make(tmp_path, text=ORIGINAL):
    p = tmp_path / "dlp.yaml"
    p.write_bytes(text.encode("utf-8"))
    return p, ConfigStore(p, clock=Clock())


def tree(d: Path) -> dict:
    return {str(f.relative_to(d)): f.read_bytes() for f in sorted(d.rglob("*")) if f.is_file()}


def test_current_returns_text_and_etag(tmp_path):
    _, store = make(tmp_path)
    text, etag = store.current()
    assert text == ORIGINAL and len(etag) == 16
    assert store.history() == []


def test_first_save_records_initial_and_new(tmp_path):
    p, store = make(tmp_path)
    _, etag = store.current()
    new = "builtin:\n  ip: off\n"
    info = store.save(new, etag, "暫停 IP")
    assert info == VersionInfo(2, "2026-10-23T09:02:00+08:00", "暫停 IP", "admin")
    hist = store.history()
    assert [(v.number, v.source) for v in hist] == [(2, "admin"), (1, "initial")]
    assert hist[1].time == "2026-10-23T09:01:00+08:00"
    assert store.snapshot(1) == ORIGINAL
    assert store.snapshot(2) == new
    assert p.read_bytes() == new.encode("utf-8")
    assert store.current()[0] == new
    lines = (tmp_path / "history" / "index.jsonl").read_text(encoding="utf-8").splitlines()
    assert set(json.loads(lines[0])) == {"number", "time", "summary", "source", "sha"}
    assert (tmp_path / "history" / "0001.yaml").is_file()


def test_save_same_text_still_records(tmp_path):
    _, store = make(tmp_path)
    _, etag = store.current()
    store.save(ORIGINAL, etag, "沒改")
    assert [v.number for v in store.history()] == [2, 1]


def test_save_writes_atomically_and_validates(tmp_path):
    p, store = make(tmp_path)
    _, etag = store.current()
    store.save("builtin:\n  ip: off\n", etag, "一")
    before_file, before_hist = p.read_bytes(), tree(tmp_path / "history")
    _, etag = store.current()
    with pytest.raises(ConfigError):
        store.save("builtin: [oops", etag, "壞的")
    with pytest.raises(ConfigError):
        store.save("custom:\n  - name: x\n    pattern: '('\n", etag, "壞的規則")
    assert p.read_bytes() == before_file
    assert tree(tmp_path / "history") == before_hist
    assert sorted(f.name for f in tmp_path.iterdir()) == ["dlp.yaml", "history"]


def test_validation_ignores_process_env(tmp_path, monkeypatch):
    # 驗證不讀環境變數（例如 pepper），結果只取決於文字
    monkeypatch.setenv("DLP_PEPPER", "x")
    _, store = make(tmp_path)
    _, etag = store.current()
    store.save("builtin:\n  ip: off\n", etag, "一")


def test_conflict(tmp_path):
    p, store = make(tmp_path)
    _, old = store.current()
    store.save("builtin:\n  ip: off\n", old, "一")
    after = p.read_bytes()
    hist = store.history()
    with pytest.raises(Conflict):
        store.save("builtin:\n  ip: mask\n", old, "二")
    assert p.read_bytes() == after
    assert store.history() == hist


def test_manual_change_recorded(tmp_path):
    p, store = make(tmp_path)
    _, etag = store.current()
    store.save("builtin:\n  ip: off\n", etag, "一")
    manual = "# 手動\nbuiltin:\n  ip: mask\n"
    p.write_bytes(manual.encode("utf-8"))
    text, etag = store.current()
    assert text == manual
    store.save("builtin:\n  ip: report\n", etag, "二")
    hist = store.history()
    assert [(v.number, v.source, v.summary) for v in hist[:2]] == [
        (4, "admin", "二"), (3, "manual", "設定檔被手動修改")]
    assert store.snapshot(3) == manual


def test_revert_creates_new_version(tmp_path):
    p, store = make(tmp_path)
    _, etag = store.current()
    store.save("builtin:\n  ip: off\n", etag, "一")
    _, etag = store.current()
    info = store.revert(1, etag)
    assert info.number == 3 and info.source == "revert" and info.summary == "回到第 1 版"
    assert p.read_bytes() == ORIGINAL.encode("utf-8")
    assert store.history()[0] == info
    _, etag = store.current()
    store.revert(2, etag)
    assert store.current()[0] == "builtin:\n  ip: off\n"
    assert store.history()[0].summary == "回到第 2 版"


def test_revert_conflict_and_missing(tmp_path):
    p, store = make(tmp_path)
    _, old = store.current()
    store.save("builtin:\n  ip: off\n", old, "一")
    with pytest.raises(Conflict):
        store.revert(1, old)
    _, etag = store.current()
    with pytest.raises(KeyError):
        store.revert(99, etag)
    with pytest.raises(KeyError):
        store.snapshot(99)
    assert p.read_bytes() == b"builtin:\n  ip: off\n"


def test_unwritable_dir(tmp_path, monkeypatch):
    p, store = make(tmp_path)
    _, etag = store.current()
    real_open = os.open

    def deny(path, *a, **k):
        if Path(path).parent.name == "history" or Path(path).parent == tmp_path:
            raise PermissionError(13, "denied")
        return real_open(path, *a, **k)

    monkeypatch.setattr(os, "open", deny)
    with pytest.raises(StoreUnavailable) as e:
        store.save("builtin:\n  ip: off\n", etag, "一")
    assert str(tmp_path) not in str(e.value) and "dlp.yaml" not in str(e.value)
    monkeypatch.undo()
    assert p.read_bytes() == ORIGINAL.encode("utf-8")
    assert store.history() == []


def test_replace_failure_rolls_back_history(tmp_path, monkeypatch):
    p, store = make(tmp_path)
    _, etag = store.current()
    store.save("builtin:\n  ip: off\n", etag, "一")
    before_file, before_hist = p.read_bytes(), store.history()
    real_replace = os.replace

    def fail_config(src, dst):
        if Path(dst) == p:
            raise PermissionError(13, "denied")
        return real_replace(src, dst)

    monkeypatch.setattr(os, "replace", fail_config)
    _, etag = store.current()
    with pytest.raises(StoreUnavailable):
        store.save("builtin:\n  ip: mask\n", etag, "二")
    monkeypatch.undo()
    assert p.read_bytes() == before_file
    assert store.history() == before_hist
    assert sorted(f.name for f in tmp_path.iterdir()) == ["dlp.yaml", "history"]
    # 之後照常可存，不會誤記成手動修改
    _, etag = store.current()
    store.save("builtin:\n  ip: mask\n", etag, "三")
    assert [(v.number, v.source) for v in store.history()] == [(3, "admin"), (2, "admin"), (1, "initial")]


def test_corrupt_index_line_skipped(tmp_path, caplog):
    _, store = make(tmp_path)
    _, etag = store.current()
    store.save("builtin:\n  ip: off\n", etag, "一")
    idx = tmp_path / "history" / "index.jsonl"
    with idx.open("ab") as f:
        f.write("{壞掉的一行 秘密內容".encode("utf-8"))
    caplog.set_level("WARNING")
    assert [v.number for v in store.history()] == [2, 1]
    assert any(r.levelname == "WARNING" for r in caplog.records)
    assert "秘密內容" not in caplog.text
    _, etag = store.current()
    store.save("builtin:\n  ip: mask\n", etag, "二")
    assert [v.number for v in store.history()] == [3, 2, 1]


def test_crlf_and_unicode_preserved(tmp_path):
    raw = "# 中文註解\r\nbuiltin:\r\n  ip: off\r\n"
    p, store = make(tmp_path, raw)
    text, etag = store.current()
    assert text == raw
    store.save(raw, etag, "一")
    assert store.snapshot(1) == raw and p.read_bytes() == raw.encode("utf-8")


def test_saves_are_serialized(tmp_path):
    _, store = make(tmp_path)
    _, etag = store.current()
    results = []

    def go(i):
        try:
            results.append(store.save(f"builtin:\n  ip: {'off' if i % 2 else 'mask'}\n", etag, str(i)))
        except Conflict:
            results.append("conflict")

    ts = [threading.Thread(target=go, args=(i,)) for i in range(8)]
    for t in ts: t.start()
    for t in ts: t.join()
    assert sum(1 for r in results if isinstance(r, VersionInfo)) == 1
    assert results.count("conflict") == 7
    assert [v.number for v in store.history()] == [2, 1]


def test_no_config_contents_logged(tmp_path, caplog):
    secret = "builtin:\n  ip: off\n# 秘密註解\n"
    _, store = make(tmp_path)
    _, etag = store.current()
    caplog.set_level("DEBUG")
    store.save(secret, etag, "一")
    with pytest.raises(ConfigError):
        store.save("# 秘密註解\nbuiltin: [", store.current()[1], "壞")
    assert "秘密註解" not in caplog.text


def test_watcher_sees_saved_file(tmp_path):
    p, store = make(tmp_path)
    w = ConfigWatcher(p, interval=0)
    v1 = w.current().version
    _, etag = store.current()
    store.save("builtin:\n  ip: off\n", etag, "一")
    cfg = w.current()
    assert cfg.version != v1 and cfg.builtin["ip"] == "off"
