import os

from log_dlp.config import BUILTIN_DEFAULTS
from log_dlp.detector.context import key_hint
from log_dlp.watcher import ConfigWatcher


class Clock:
    t = 0.0
    def __call__(self): return self.t

def test_reload_after_change(tmp_path):
    p = tmp_path / "c.yaml"; p.write_text("builtin:\n  ip: report\n", encoding="utf-8")
    clock = Clock(); w = ConfigWatcher(p, interval=1.0, clock=clock)
    v1 = w.current().version
    p.write_text("builtin:\n  ip: off\n", encoding="utf-8")
    clock.t = 0.5; assert w.current().version == v1        # 未到檢查間隔
    clock.t = 1.5; assert w.current().builtin["ip"] == "off" and w.error is None

def test_bad_edit_keeps_previous(tmp_path):
    p = tmp_path / "c.yaml"; p.write_text("builtin:\n  ip: off\n", encoding="utf-8")
    clock = Clock(); w = ConfigWatcher(p, clock=clock)
    good = w.current()
    p.write_text("builtin: [oops", encoding="utf-8"); clock.t = 2
    assert w.current() is good and w.error

def test_bad_context_edit_keeps_previous(tmp_path):
    p = tmp_path / "c.yaml"; p.write_text("context:\n  disable: [version]\n", encoding="utf-8")
    clock = Clock(); w = ConfigWatcher(p, clock=clock)
    good = w.current()
    p.write_text("context:\n  window: 0\n", encoding="utf-8"); clock.t = 2
    assert w.current() is good and "context" in w.error

def test_context_reload_takes_effect(tmp_path):
    p = tmp_path / "c.yaml"; p.write_text("", encoding="utf-8")
    clock = Clock(); w = ConfigWatcher(p, clock=clock)
    assert key_hint("version", w.current().context) == ("not_sensitive", None)
    p.write_text("context:\n  disable: [version]\n  sensitive: {staff_no: tw_id}\n", encoding="utf-8"); clock.t = 2
    c = w.current().context
    assert key_hint("version", c) is None and key_hint("staff_no", c) == ("sensitive", "tw_id")

def test_replace_by_rename_is_seen(tmp_path):
    p = tmp_path / "c.yaml"; p.write_text("builtin:\n  ip: report\n", encoding="utf-8")
    clock = Clock(); w = ConfigWatcher(p, clock=clock); w.current()
    tmp = tmp_path / "c.yaml.tmp"; tmp.write_text("builtin:\n  ip: off\n", encoding="utf-8")
    os.replace(tmp, p); clock.t = 2                         # 編輯器「另存再改名」
    assert w.current().builtin["ip"] == "off"

def test_missing_file_uses_default(tmp_path):
    w = ConfigWatcher(tmp_path / "none.yaml")
    assert w.current().version == "default" and w.error == "檔案不存在"

def test_unexpected_exception_keeps_previous(tmp_path, monkeypatch):
    import log_dlp.watcher as watcher
    p = tmp_path / "c.yaml"; p.write_text("builtin:\n  ip: off\n", encoding="utf-8")
    clock = Clock(); w = ConfigWatcher(p, clock=clock)
    good = w.current()
    def boom(text, **kw): raise RuntimeError("secret content")
    monkeypatch.setattr(watcher, "parse_config", boom)
    p.write_text("builtin:\n  ip: report\n", encoding="utf-8"); clock.t = 2
    assert w.current() is good and w.error == "RuntimeError"

def test_unexpected_exception_at_startup_uses_default(tmp_path, monkeypatch):
    import log_dlp.watcher as watcher
    p = tmp_path / "c.yaml"; p.write_text("builtin:\n  ip: off\n", encoding="utf-8")
    def boom(text, **kw): raise RuntimeError("secret content")
    monkeypatch.setattr(watcher, "parse_config", boom)
    w = ConfigWatcher(p)
    assert w.current().version == "default" and w.error == "RuntimeError"

def test_truncated_file_keeps_previous(tmp_path):
    p = tmp_path / "c.yaml"; p.write_text("builtin:\n  ip: off\n", encoding="utf-8")
    clock = Clock(); w = ConfigWatcher(p, clock=clock)
    good = w.current()
    p.write_text("", encoding="utf-8"); clock.t = 2
    assert w.current() is good and w.error == "設定檔為空"

def test_empty_file_at_startup_uses_default(tmp_path):
    p = tmp_path / "c.yaml"; p.write_text("", encoding="utf-8")
    w = ConfigWatcher(p)
    assert w.current().builtin == BUILTIN_DEFAULTS and w.error is None

def test_concurrent_reload_ends_on_newest_config(tmp_path, monkeypatch):
    import itertools
    import threading
    import log_dlp.watcher as watcher
    p = tmp_path / "c.yaml"; p.write_text("builtin:\n  ip: mask\n", encoding="utf-8")
    ticks = itertools.count()
    w = ConfigWatcher(p, interval=1.0, clock=lambda: next(ticks) * 10.0)
    real, entered, release = watcher.parse_config, threading.Event(), threading.Event()
    def slow_first(text, **kw):
        if not entered.is_set():
            entered.set(); release.wait(5)             # 第一個執行緒卡在解析舊版
        return real(text, **kw)
    monkeypatch.setattr(watcher, "parse_config", slow_first)
    p.write_text("builtin:\n  ip: off\n", encoding="utf-8")
    a = threading.Thread(target=w.current); a.start()
    assert entered.wait(5)
    p.write_text("builtin:\n  ip: report\n", encoding="utf-8")   # 解析途中又存了新版
    b = threading.Thread(target=w.current); b.start(); b.join(0.5)
    release.set(); a.join(5); b.join(5)
    others = [threading.Thread(target=w.current) for _ in range(4)]
    for t in others: t.start()
    for t in others: t.join(5)
    assert w.current().builtin["ip"] == "report" and w.error is None
