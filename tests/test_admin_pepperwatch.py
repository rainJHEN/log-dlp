import json
import logging

import pytest

from log_dlp import cli
from log_dlp.admin.pepperwatch import PepperWatch
from log_dlp.config import parse_config
from log_dlp.pseudonym import fingerprint
from log_dlp.server import degraded

OLD = "old-pepper-for-test-0123456789abcdef"
NEW = "new-pepper-for-test-0123456789abcdef"


def test_first_sight_records_fingerprint(tmp_path):
    watch = PepperWatch(tmp_path / "history")
    assert watch.status(OLD) == "ok"
    data = json.loads((tmp_path / "history" / "pepper.json").read_text(encoding="utf-8"))
    assert data == {"fingerprint": fingerprint(OLD)}


def test_same_pepper_ok_changed_pepper_changed(tmp_path):
    PepperWatch(tmp_path).status(OLD)
    watch = PepperWatch(tmp_path)  # 閘門重新啟動
    assert watch.status(OLD) == "ok"
    assert watch.status(NEW) == "changed"
    assert watch.status(NEW) == "changed"  # 沒確認前一直警告，不會自己改記
    assert json.loads((tmp_path / "pepper.json").read_text(encoding="utf-8")) == {"fingerprint": fingerprint(OLD)}


def test_acknowledge_records_new(tmp_path):
    watch = PepperWatch(tmp_path)
    watch.status(OLD)
    watch.acknowledge(NEW)
    assert watch.status(NEW) == "ok" and watch.status(OLD) == "changed"


def test_missing_pepper_does_not_touch_record(tmp_path):
    watch = PepperWatch(tmp_path / "history")
    assert watch.status(None) == "missing"
    assert not (tmp_path / "history").exists()
    watch.status(OLD)
    before = (tmp_path / "history" / "pepper.json").read_bytes()
    assert watch.status(None) == "missing"
    assert (tmp_path / "history" / "pepper.json").read_bytes() == before
    assert watch.status(OLD) == "ok"  # 暫時讀不到不算換過


def test_record_never_contains_pepper(tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    watch = PepperWatch(tmp_path)
    watch.status(OLD)
    watch.status(NEW)
    watch.acknowledge(NEW)
    for p in tmp_path.rglob("*"):
        if p.is_file():
            text = p.read_text(encoding="utf-8")
            assert OLD not in text and NEW not in text
    assert OLD not in caplog.text and NEW not in caplog.text


def test_unwritable_directory_still_answers(tmp_path, caplog):
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    watch = PepperWatch(blocker / "history")  # 資料夾建不起來
    with caplog.at_level(logging.WARNING, logger="dlp"):
        assert watch.status(OLD) == "ok"
    assert "金鑰指紋" in caplog.text and OLD not in caplog.text
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="dlp"):
        assert watch.status(OLD) == "ok"
    assert caplog.text == ""  # /healthz 每次都會問，不重複洗版
    with pytest.raises(OSError):
        watch.acknowledge(NEW)


@pytest.mark.parametrize("content", ["{壞掉", "[]", '{"fingerprint": ""}', '{"other": "x"}'])
def test_corrupt_record_counts_as_changed_until_ack(tmp_path, caplog, content):
    record = tmp_path / "pepper.json"
    record.write_text(content, encoding="utf-8")
    before = record.read_bytes()
    watch = PepperWatch(tmp_path)
    with caplog.at_level(logging.WARNING, logger="dlp"):
        assert watch.status(OLD) == "changed"
        assert watch.status(OLD) == "changed"
    assert "金鑰指紋" in caplog.text and caplog.text.count("金鑰指紋") == 1  # 不重複洗版
    assert record.read_bytes() == before  # 確認前不覆寫
    assert watch.status(None) == "missing"
    watch.acknowledge(OLD)
    assert watch.status(OLD) == "ok"
    assert json.loads(record.read_text(encoding="utf-8")) == {"fingerprint": fingerprint(OLD)}


def test_degraded_with_pepper_status():
    cfg = parse_config("", pepper=OLD)
    assert degraded(cfg) == [] and degraded(cfg, "ok") == [] and degraded(cfg, "missing") == []
    assert degraded(cfg, "changed") == ["金鑰換過了"]
    no_pepper = parse_config("builtin:\n  tw_id: hmac\n", env={})
    assert degraded(no_pepper) == ["hmac→mask"]
    assert degraded(no_pepper, "changed") == ["hmac→mask", "金鑰換過了"]


def test_serve_records_fingerprint_at_startup(monkeypatch, tmp_path):
    """啟動時就比對：用金鑰 A 啟動、沒有任何請求就換金鑰 B 重啟，仍要偵測到換過。"""
    seen = {}
    p = tmp_path / "c.yaml"
    p.write_text("", encoding="utf-8")
    monkeypatch.setattr("uvicorn.run", lambda app, host, port, **kw: seen.update(app=app))
    monkeypatch.setenv("DLP_PEPPER", OLD)
    assert cli.main(["serve", "--config", str(p)]) == 0  # 沒有任何請求
    assert json.loads((tmp_path / "history" / "pepper.json").read_text(encoding="utf-8")) == {
        "fingerprint": fingerprint(OLD)}
    monkeypatch.setenv("DLP_PEPPER", NEW)
    assert cli.main(["serve", "--config", str(p)]) == 0
    from fastapi.testclient import TestClient
    assert TestClient(seen["app"]).get("/healthz").json()["degraded"] == ["金鑰換過了"]


def test_serve_builds_watch_in_history_dir(monkeypatch, tmp_path):
    seen = {}
    p = tmp_path / "c.yaml"
    p.write_text("", encoding="utf-8")
    monkeypatch.setenv("DLP_PEPPER", OLD)
    monkeypatch.setattr("uvicorn.run", lambda app, host, port, **kw: seen.update(app=app))
    assert cli.main(["serve", "--config", str(p)]) == 0
    from fastapi.testclient import TestClient
    client = TestClient(seen["app"])
    assert client.get("/healthz").json()["degraded"] == []
    assert json.loads((tmp_path / "history" / "pepper.json").read_text(encoding="utf-8")) == {
        "fingerprint": fingerprint(OLD)}
