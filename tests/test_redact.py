import pytest

from log_dlp.detector import Finding
from log_dlp.redact import redact

F = lambda t, a, s, e, d="regex": Finding(t, d, s, e, a)


@pytest.mark.parametrize("type_,value,action,expected", [
    ("exam_ticket", "secret", "drop", "[REDACTED]"),
    ("exam_ticket", "EX20261019", "mask", "[exam_ticket]"),
    ("exam_ticket", "A123456789", "hmac", "[exam_ticket]"),
    ("phone", "0909-937-266", "mask_phone", "09**-***-266"),
    ("phone", "+886-979-473-834", "mask_phone", "09**-***-834"),
    ("email", "waynelawrence@mail.example.edu.tw", "mask_email", "w***@mail.example.edu.tw"),
    ("email", "wang%40example.com", "mask_email", "w***@example.com"),
    ("card_number", "4034-1316-4752-5539", "keep_last4", "****-****-****-5539"),
    ("card_number", "3737 940265 42354", "keep_last4", "**** ****** *2354"),
    ("exam_ticket", "10.0.0.1", "report", "10.0.0.1"),
])
def test_actions(type_, value, action, expected):
    out, fs = redact(f"x {value} y", [F(type_, action, 2, 2 + len(value))])
    assert out == f"x {expected} y" and out[fs[0].start:fs[0].end] == expected


def test_overlap_takes_strictest_and_union():
    out, fs = redact("v=4111111111111111", [F("card_number", "keep_last4", 2, 18), F("x", "report", 2, 10, "custom"),
                                             F("cvv", "drop", 14, 18, "keyword")])
    assert out == "v=[REDACTED]" and len(fs) == 1 and fs[0].type == "cvv"


def test_custom_report_cannot_weaken_builtin_drop():
    out, _ = redact("pw", [F("password", "drop", 0, 2, "keyword"), F("mine", "report", 0, 2, "custom")])
    assert out == "[REDACTED]"


def test_positions_shift_after_earlier_replacement():
    out, fs = redact("a=secret b=0909-937-266", [F("password", "drop", 2, 8), F("phone", "mask_phone", 11, 23)])
    assert [out[f.start:f.end] for f in fs] == ["[REDACTED]", "09**-***-266"]


def test_no_findings_returns_text():
    assert redact("plain", []) == ("plain", [])


def test_touching_spans_do_not_merge():
    out, fs = redact("abcd", [F("a", "drop", 0, 2), F("b", "mask", 2, 4)])
    assert out == "[REDACTED][b]" and len(fs) == 2


def test_equal_severity_prefers_longer_original_span():
    _, fs = redact("abcdef", [F("short", "mask", 0, 2), F("long", "mask", 1, 6)])
    assert len(fs) == 1 and fs[0].type == "long"


def test_unknown_action_fails_closed_and_beats_report():
    out, _ = redact("secret", [F("x", "hash", 0, 6)])
    assert out == "[REDACTED]"
    out, _ = redact("secret", [F("x", "report", 0, 6, "custom"), F("y", "hash", 0, 6)])
    assert out == "[REDACTED]"


def test_report_keeps_original_undecoded():
    out, _ = redact("a%40b+c", [F("x", "report", 0, 7)])
    assert out == "a%40b+c"


def test_keep_last4_with_too_few_digits_is_redacted():
    out, _ = redact("1.2.3.4", [F("ip", "keep_last4", 0, 7)])
    assert out == "[REDACTED]"


@pytest.mark.parametrize("type_,value,action", [
    ("x", "1234", "keep_last4"), ("x", "secret", "keep_last4"), ("card_number", "1234", "keep_last4"),
    ("phone", "0909-937-266 0912-345-678", "mask_phone"), ("email", "a@b.com,c@d.com", "mask_email"),
    ("member_no", "M12345678", "keep_last4"),
])
def test_format_action_needs_fullmatch_of_builtin_pattern(type_, value, action):
    out, fs = redact(value, [F(type_, action, 0, len(value))])
    assert out == f"[{type_}]" and fs[0].action == "mask"


@pytest.mark.parametrize("text,leaks", [
    ("GET /send?to=zz1first%40example.com%2Czz2second%40example.com HTTP/1.1", ["zz2second"]),
    ("to zz1first@example.com+zz2second@example.com ok", ["zz2second"]),
    ("data=card%3D4111111111111111%26cvv%3D608", ["608", "1111"]),
])
def test_wide_encoded_span_does_not_leak_second_value(text, leaks):
    from log_dlp import default_config, detect
    out, _ = redact(text, detect(text, default_config(env={})))
    for leak in leaks:
        assert leak not in out


@pytest.mark.parametrize("text,findings,leak", [
    ("a@4111111111111111.com", [F("email", "mask_email", 0, 22), F("card_number", "keep_last4", 2, 18)],
     "4111111111111111"),
    ("a@0912345678.tw", [F("email", "mask_email", 0, 15), F("phone", "mask_phone", 2, 12)], "0912345678"),
    ("4111 1111 1111 1111wang@x.tw", [F("card_number", "keep_last4", 0, 19), F("email", "mask_email", 15, 28)],
     "wang"),
])
def test_mixed_type_overlap_with_format_action_masks_whole_union(text, findings, leak):
    out, fs = redact(text, findings)
    assert leak not in out and len(fs) == 1
    assert out == f"[{fs[0].type}]" and fs[0].action == "mask"


def test_mixed_type_overlap_from_real_detect_hides_card():
    from log_dlp import default_config, detect
    text = "a@4111111111111111.com"
    out, _ = redact(text, detect(text, default_config(env={})))
    assert "4111111111111111" not in out and "1111" not in out


def test_same_type_overlap_keeps_format_action():
    out, fs = redact("4111111111111111", [F("card_number", "keep_last4", 0, 16),
                                          F("card_number", "keep_last4", 0, 16, "custom")])
    assert out == "************1111" and fs[0].action == "keep_last4"


def test_unknown_action_reported_as_drop():
    _, fs = redact("secret", [F("x", "hash", 0, 6)])
    assert fs[0].action == "drop"


def test_chained_overlap_merges_into_one_strictest():
    out, fs = redact("abcdefghij", [F("a", "report", 0, 5), F("b", "mask", 4, 8), F("c", "keep_last4", 7, 10)])
    assert out == "[b]" and len(fs) == 1 and (fs[0].start, fs[0].end, fs[0].action) == (0, 3, "mask")


def test_report_does_not_downgrade_format_action_in_merge():
    text = "04595257@example.com"
    out, fs = redact(text, [F("email", "mask_email", 0, 20), F("ubn", "report", 0, 8, "checksum")])
    assert out == "0***@example.com" and fs[0].action == "mask_email"
    card = "55555555 55554444"
    out, _ = redact(card, [F("card_number", "keep_last4", 0, 17, "checksum"), F("ubn", "report", 0, 8, "checksum")])
    assert out == "******** ****4444"


def test_regex_report_still_counts_as_other_type_in_merge():
    out, _ = redact("1.2.3.4@x.com", [F("email", "mask_email", 0, 13), F("ip", "report", 0, 7)])
    assert out == "[email]"
