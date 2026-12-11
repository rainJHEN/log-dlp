import pytest

from log_dlp import default_config, detect
from log_dlp.config import parse_config
from log_dlp.detector.builtin import keyword_type

CFG = default_config(env={})
LINE = ("2026-10-10 18:32:01,895 INFO [app.register] rid=9048cc6b01c18fe4 新用戶: {'name': '蔡佳心', "
        "'id_no': 'T261093159', 'phone': '0909-937-266', 'email': 'test.ya4haq@example.com'}")


def spans(text, findings):
    return {(f.type, text[f.start:f.end]) for f in findings}


def test_detects_register_line():
    got = spans(LINE, detect(LINE, CFG))
    assert {("tw_id", "T261093159"), ("phone", "0909-937-266"), ("email", "test.ya4haq@example.com")} <= got


@pytest.mark.parametrize("text,type_,value", [
    ("arc D955940782 end", "arc_id", "D955940782"),
    ("tel +886-979-473-834", "phone", "+886-979-473-834"),
    ("card 4034-1316-4752-5539 ok", "card_number", "4034-1316-4752-5539"),
    ("card 3737 940265 42354 ok", "card_number", "3737 940265 42354"),
    ("Authorization: Bearer sk_test_Fk3vQ9mZ2xLp8RtY6wNc4Hb1", "api_key", "sk_test_Fk3vQ9mZ2xLp8RtY6wNc4Hb1"),
    ("t=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-_123", "jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-_123"),
    ("from 10.0.0.12 ok", "ip", "10.0.0.12"),
    ("mail Alex67+shop@example.com.TW", "email", "Alex67+shop@example.com.TW"),
])
def test_builtin_types(text, type_, value):
    assert (type_, value) in spans(text, detect(text, CFG))


@pytest.mark.parametrize("key,expected", [
    ("password", "password"), ("new_password", "password"), ("old-password", "password"),
    ("user_pwd", "password"), ("x-api-key", "api_key"), ("X-Api-Key", "api_key"),
    ("client-secret", "api_key"), ("proxy-authorization", "api_key"),
    ("access_token", "api_key"), ("refresh_token", "api_key"), ("x-auth-token", "api_key"), ("token", "api_key"),
    ("password_hint", None), ("password_policy", None), ("api_key_id", None),
    ("token_type", None), ("token_count", None), ("boarding_pass", None), ("bypass", None),
])
def test_keyword_type_segments(key, expected):
    assert keyword_type(key) == expected


def test_findings_carry_action_and_detector():
    # id_no 是「是個資」欄位名稱：同一範圍另有 context finding
    assert {(f.action, f.detector) for f in detect(LINE, CFG) if f.type == "tw_id"} == {("hmac", "checksum"), ("hmac", "context")}


def test_off_disables_type():
    assert detect("from 10.0.0.12", parse_config("builtin:\n  ip: off\n", env={})) == []


def test_no_false_hit_on_rid_and_timestamp():
    assert not [f for f in detect(LINE, CFG) if f.type in ("card_number", "phone") and "2026" in LINE[f.start:f.end]]


def test_allow_pattern_removes_finding():
    cfg = parse_config("allowlist:\n  patterns: ['A1234567\\d{2}']\n", env={})
    assert detect("id A123456789", cfg) == []


def test_findings_sorted_and_hold_no_value():
    fs = detect(LINE, CFG)
    assert [f.start for f in fs] == sorted(f.start for f in fs)
    assert not any("T261093159" in repr(f) for f in fs)


PEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z\nqVt7Xk9pLm==\n-----END RSA PRIVATE KEY-----"


def test_private_key_block_covered_through_end_line():
    from log_dlp.redact import redact
    text = f"key loaded {PEM} done"
    keys = [f for f in detect(text, CFG) if f.type == "api_key"]
    assert [text[f.start:f.end] for f in keys] == [PEM]
    assert redact(text, detect(text, CFG))[0] == "key loaded [REDACTED] done"


def test_private_key_without_end_runs_to_end_of_text():
    text = "x -----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z\nqVt7Xk9pLm== tail"
    keys = [f for f in detect(text, CFG) if f.type == "api_key"]
    assert [(f.start, f.end) for f in keys] == [(2, len(text))]


@pytest.mark.parametrize("text,type_,value", [
    ("'id_no': 't261093159'", "tw_id", "t261093159"),
    ("'id_no': 'd955940782'", "arc_id", "d955940782"),
    ("'id_no': 'ac12345679'", "arc_id", "ac12345679"),
])
def test_lowercase_ids(text, type_, value):
    assert (type_, value) in spans(text, detect(text, CFG))


def test_lowercase_id_not_hit_inside_hex_rid():
    assert not [f for f in detect("trace 9e19aa1a2df3fd61 e1a2345678 ok", CFG) if f.type in ("tw_id", "arc_id")]


JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-_123"


@pytest.mark.parametrize("text", [f"權杖{JWT}", f"Authorization: Bearer {JWT}", f"token={JWT}中文"])
def test_jwt_detected_next_to_cjk_and_after_bearer(text):
    from log_dlp.redact import redact
    out, _ = redact(text, detect(text, CFG))
    assert JWT not in out and "eyJzdWIiOiIxIn0" not in out
