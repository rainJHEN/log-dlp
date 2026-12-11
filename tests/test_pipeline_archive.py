import json
from dataclasses import replace

import pytest

from log_dlp.config import parse_config
from log_dlp.pipeline import archive_error_record, process

PEPPER = "p" * 40


@pytest.fixture
def cfg_with_pepper():
    return parse_config("", pepper=PEPPER, env={})


@pytest.fixture
def cfg_with_custom_drop():
    text = "custom:\n  - name: 內部代碼\n    field: secret_code\n    action: drop\n"
    return parse_config(text, pepper=PEPPER, env={})


def test_archive_keeps_pii_drops_secrets(cfg_with_pepper):
    rec = {"log": "id=A123456789 phone=0912345678 password=hunter2 cvv=123", "rid": "r1"}
    r = process(rec, cfg_with_pepper, archive=True)
    a = r.archive_record["log"]
    assert "A123456789" in a and "0912345678" in a
    assert "hunter2" not in a and "cvv=123" not in a and "[REDACTED]" in a
    assert "dlp" not in r.archive_record and rec["log"].startswith("id=A1")  # 原紀錄不被改
    assert r.archive_record["rid"] == "r1"


def test_secret_dropped_even_when_off(cfg_with_pepper):
    cfg = replace(cfg_with_pepper, builtin={**cfg_with_pepper.builtin, "cvv": "off", "password": "mask"})
    a = process({"log": "cvv=987 password=hunter2"}, cfg, archive=True).archive_record["log"]
    assert "987" not in a and "hunter2" not in a


def test_secret_dropped_even_when_off_for_record_key(cfg_with_pepper):
    cfg = replace(cfg_with_pepper, builtin={**cfg_with_pepper.builtin, "cvv": "off"})
    r = process({"cvv": 987, "id": "A123456789"}, cfg, archive=True)
    assert r.archive_record["cvv"] == "[REDACTED]" and r.archive_record["id"] == "A123456789"
    assert r.redacted_record["cvv"] == 987  # ES 那一軌照設定（不遮）


def test_archive_nested_and_custom_drop(cfg_with_custom_drop):  # 自訂規則 action: drop
    a = process({"req": {"body": {"secret_code": "ZX-9981"}}}, cfg_with_custom_drop, archive=True).archive_record
    assert "ZX-9981" not in json.dumps(a)


def test_archive_keeps_non_string_scalars(cfg_with_pepper):
    rec = {"card": 4111111111111111, "amount": 6800, "ok": True, "note": None, "rate": 1.5,
           "tags": ["A123456789", 3], "trace_id": {"x": "A123456789"}}
    r = process(rec, cfg_with_pepper, archive=True)
    assert r.archive_record == rec
    assert r.redacted_record["card"] != 4111111111111111  # ES 那一軌照常遮


def test_archive_false_is_none(cfg_with_pepper):
    assert process({"log": "A123456789"}, cfg_with_pepper).archive_record is None


def test_pseudonyms_listed(cfg_with_pepper):
    r = process({"log": "A123456789 again A123456789 and B223456782"}, cfg_with_pepper)
    codes = r.redacted_record["dlp"]["pseudonyms"]
    assert len(codes) == 2 and all(c.startswith("ID_") and len(c) == 15 for c in codes)
    assert codes[0] in r.redacted_record["log"] and codes[1] in r.redacted_record["log"]
    assert r.redacted_record["log"].index(codes[0]) < r.redacted_record["log"].index(codes[1])


def test_pseudonyms_from_keys_and_ints(cfg_with_pepper):
    r = process({"A123456789": "x", "card": 4111111111111111},
                replace(cfg_with_pepper, builtin={**cfg_with_pepper.builtin, "card_number": "hmac"}))
    codes = r.redacted_record["dlp"]["pseudonyms"]
    assert [c[:3] for c in codes] == ["ID_"] and codes[0] in r.redacted_record
    # 整數卡號遮到時值變 null，代號不會出現在輸出，不列入
    assert r.redacted_record["card"] is None


def test_pseudonyms_with_archive_mode_two(cfg_with_pepper):
    cfg = replace(cfg_with_pepper, builtin={**cfg_with_pepper.builtin, "cvv": "off"})
    r = process({"log": "A123456789"}, cfg, archive=True)
    assert len(r.redacted_record["dlp"]["pseudonyms"]) == 1


def test_no_pepper_no_pseudonyms():
    cfg = parse_config("", env={})
    assert process({"log": "A123456789"}, cfg).redacted_record["dlp"]["pseudonyms"] == []


def test_preview_has_no_pseudonyms(cfg_with_pepper):
    assert process({"log": "A123456789"}, cfg_with_pepper, preview=True).redacted_record["dlp"]["pseudonyms"] == []


def test_archive_error_record_has_no_message(cfg_with_pepper):
    out = archive_error_record({"log": "A123456789", "container_name": "/app"}, ValueError(), cfg_with_pepper)
    assert "log" not in out and out["dlp"]["error"] == "ValueError"
    assert out["container_name"] == "/app"


def test_secret_types_not_from_admin():
    from log_dlp.admin import view
    from log_dlp.detector import SECRET_TYPES
    assert SECRET_TYPES == {"password", "cvv", "api_key", "jwt"} and view.SECRET_TYPES is SECRET_TYPES


def test_one_detection_pass_when_secrets_drop(cfg_with_pepper, monkeypatch):
    import log_dlp.pipeline as pl
    calls = []
    real = pl.detect
    monkeypatch.setattr(pl, "detect", lambda *a, **k: calls.append(1) or real(*a, **k))
    rec = {"log": "A123456789 password=x", "n": {"cvv": 123}}
    process(rec, cfg_with_pepper)
    plain = len(calls)
    calls.clear()
    process(rec, cfg_with_pepper, archive=True)
    assert len(calls) == plain
