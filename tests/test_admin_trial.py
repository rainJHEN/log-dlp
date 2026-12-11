import logging

import pytest

from log_dlp.admin.trial import Mark, check_examples, release_options, trial
from log_dlp.config import default_config, parse_config

BS = chr(92)
NHI = ("custom:\n  - name: 健保卡號\n    pattern: '" + BS + "d{4} " + BS + "d{4} " + BS + "d{4}'\n"
       "    action: keep_ends\n    front: 2\n    back: 2\n"
       "    examples: ['0000 1234 5678']\n    counter_examples: ['2026 10 23']\n")
LINE = "訂單 A123456789 已出貨，電話 0912-345-678"


def cfg(text=""):
    return default_config(env={}) if not text else parse_config(text, env={})


def mark_of(c, text, value):
    _, marks = trial(c, text)
    return next(m for m in marks if text[m.start:m.end] == value)


def test_trial_marks_positions():
    out, marks = trial(cfg(), LINE)
    assert [LINE[m.start:m.end] for m in marks] == ["A123456789", "0912-345-678"]
    assert [m.label for m in marks] == ["身分證", "手機"]
    assert [m.type for m in marks] == ["tw_id", "phone"]
    assert all(m.source == "builtin" for m in marks)
    assert [m.replacement for m in marks] == ["[tw_id]", "09**-***-678"]
    assert out == "訂單 [tw_id] 已出貨，電話 09**-***-678"
    assert all(isinstance(m, Mark) for m in marks)


def test_trial_marks_positions_after_length_changes():
    text = "a@example.com 與 A123456789 與 b@example.com"
    _, marks = trial(cfg(), text)
    assert [text[m.start:m.end] for m in marks] == ["a@example.com", "A123456789", "b@example.com"]


def test_trial_custom_mark():
    text = "病患健保卡 0000 1234 5678"
    out, marks = trial(cfg(NHI), text)
    assert out == "病患健保卡 00** **** **78"
    assert [(text[m.start:m.end], m.type, m.label, m.source, m.replacement) for m in marks] == [
        ("0000 1234 5678", "健保卡號", "健保卡號", "custom", "00** **** **78")]


def test_trial_does_not_touch_stats_or_logs(caplog):
    caplog.set_level(logging.DEBUG)
    trial(cfg(NHI), LINE + " 0000 1234 5678")
    release_options(cfg(NHI), LINE, 3, 13)
    check_examples(cfg(NHI), "健保卡號", ["0000 1234 5678"], ["2026 10 23"])
    for rec in caplog.records:
        msg = rec.getMessage()
        assert "A123456789" not in msg and "0912" not in msg and "訂單" not in msg and "0000 1234" not in msg
    assert caplog.records == []


def test_release_options_hint_first():
    opts = release_options(cfg(), LINE, 3, 13)
    assert opts[0] == {"kind": "hint", "word": "訂單"}
    assert {"kind": "value", "value": "A123456789"} in opts
    assert [o["kind"] for o in opts] == ["hint", "value"]


def test_release_options_hint_skips_symbols_and_digits():
    text = "ord=A123456789"
    assert release_options(cfg(), text, 4, 14)[0] == {"kind": "hint", "word": "ord"}
    text = "訂單:  A123456789"
    assert release_options(cfg(), text, 5, 15)[0] == {"kind": "hint", "word": "訂單"}


def test_release_options_no_hint_when_word_out_of_window():
    text = "訂單 ............ A123456789"
    start = text.index("A")
    opts = release_options(cfg(), text, start, start + 10)
    assert [o["kind"] for o in opts] == ["value"]


def test_release_options_no_hint_across_line():
    text = "訂單\nA123456789"
    opts = release_options(cfg(), text, 3, 13)
    assert [o["kind"] for o in opts] == ["value"]


def test_release_options_field():
    c = cfg("context:\n  disable: [order_id]\n")
    text = '{"order_id": "A123456789"}'
    start = text.index("A")
    opts = release_options(c, text, start, start + 10)
    assert {"kind": "field", "field": "order_id"} in opts
    assert {"kind": "allow_field", "field": "order_id"} in opts
    assert {"kind": "value", "value": "A123456789"} in opts
    kinds = [o["kind"] for o in opts]
    assert kinds.index("field") < kinds.index("value") < kinds.index("allow_field")


def test_release_options_non_context_type():
    text = '{"contact": "amy@example.com"}'
    start = text.index("amy")
    opts = release_options(cfg(), text, start, start + len("amy@example.com"))
    kinds = [o["kind"] for o in opts]
    assert "hint" not in kinds and "field" not in kinds
    assert {"kind": "value", "value": "amy@example.com"} in opts
    assert {"kind": "allow_field", "field": "contact"} in opts


def test_release_options_custom():
    text = "病患健保卡 0000 1234 5678"
    opts = release_options(cfg(NHI), text, 6, 20)
    assert opts == [{"kind": "value", "value": "0000 1234 5678"}, {"kind": "edit_custom", "name": "健保卡號"}]


def test_release_options_unmasked_position_returns_nothing():
    assert release_options(cfg(), LINE, 0, 2) == []


def test_check_examples():
    rows = check_examples(cfg(NHI), "健保卡號", ["0000 1234 5678"], ["2026 10 23"])
    assert rows == [
        {"text": "0000 1234 5678", "after": "00** **** **78", "expected": "mask", "ok": True},
        {"text": "2026 10 23", "after": "2026 10 23", "expected": "keep", "ok": True},
    ]
    rows = check_examples(cfg(NHI), "健保卡號", ["0000 1234 5678", "12345"], ["1111 2222 3333"])
    assert [r["ok"] for r in rows] == [True, False, False]
    assert rows[2]["after"] == "11** **** **33" and rows[2]["expected"] == "keep"


# ---- fix round 1 ----------------------------------------------------------------------------------------------

def _apply_hint(word):
    from log_dlp.admin.edits import apply_edit
    new_text, _ = apply_edit("", {"op": "add_hint", "kind": "not_sensitive", "word": word})
    return parse_config(new_text, env={})


HINT_SENTENCES = [
    ("訂單 A123456789 已出貨", "A123456789"),
    ("身分證 A123456789", "A123456789"),
    ("已出貨，電話 0912-345-678", "0912-345-678"),
    ("客戶身分證字號 A123456789", "A123456789"),
    ("出貨單號：A123456789", "A123456789"),
    ("shipNo A123456789", "A123456789"),
    ("ref-code=0912345678", "0912345678"),
    ("退貨 單 A123456789", "A123456789"),
]


@pytest.mark.parametrize("text, number", HINT_SENTENCES)
def test_offered_hint_actually_releases(text, number):
    start = text.index(number)
    hints = [o["word"] for o in release_options(cfg(), text, start, start + len(number)) if o["kind"] == "hint"]
    for word in hints:
        _, marks = trial(_apply_hint(word), text)
        assert not any(m.start < start + len(number) and start < m.end for m in marks), word


@pytest.mark.parametrize("text", ["身分證 A123456789", "已出貨，電話 0912-345-678", "客戶身分證字號 A123456789"])
def test_no_hint_when_word_is_or_contains_sensitive_word(text):
    m = trial(cfg(), text)[1][0]
    assert all(o["kind"] != "hint" for o in release_options(cfg(), text, m.start, m.end))


def test_no_hint_when_word_already_a_hint_even_if_disabled():
    c = cfg("context:\n  disable: [order_id]\n")
    text = "order_id A123456789"
    assert all(o["kind"] != "hint" for o in release_options(c, text, 9, 19))


def test_hint_word_ignores_escaped_newline():
    text = '{"msg":"foo' + BS + 'nA123456789"}'
    start = text.index("A")
    opts = release_options(cfg(), text, start, start + 10)
    assert all(o["kind"] != "hint" for o in opts)
    text = BS + '"x A123456789'
    start = text.index("A")
    assert all(o["kind"] != "hint" for o in release_options(cfg(), text, start, start + 10))


def test_field_option_only_when_value_is_the_number():
    text = '{"msg":"foo 出貨了 A123456789"}'
    start = text.index("A")
    kinds = [o["kind"] for o in release_options(cfg(), text, start, start + 10)]
    assert "field" not in kinds and "allow_field" in kinds
    text = '{"member":" A123456789 "}'
    start = text.index("A")
    assert {"kind": "field", "field": "member"} in release_options(cfg(), text, start, start + 10)


def test_check_examples_partial_mask_is_not_ok():
    rows = check_examples(cfg(NHI), "健保卡號", ["0000 1234 5678 9012"], [])
    assert rows[0]["after"] == "00** **** **78 9012" and rows[0]["ok"] is False


def test_check_examples_masked_by_other_rule_is_not_ok():
    rows = check_examples(cfg(NHI), "健保卡號", ["A123456789"], [])
    assert rows[0]["after"] != "A123456789" and rows[0]["ok"] is False


@pytest.mark.parametrize("text, number, word", [
    ("訂單 A123456789 已出貨", "A123456789", "訂單"), ("出貨單號：A123456789", "A123456789", "出貨單號"),
    ("shipNo A123456789", "A123456789", "shipNo"), ("ref-code=0912345678", "0912345678", "ref-code")])
def test_hint_offered_for_plain_words(text, number, word):
    start = text.index(number)
    assert release_options(cfg(), text, start, start + len(number))[0] == {"kind": "hint", "word": word}
