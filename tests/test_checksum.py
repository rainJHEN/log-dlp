import pytest

from log_dlp.detector.checksum import card_span, card_spans, luhn_valid, valid_old_arc, valid_tw_id, valid_ubn


@pytest.mark.parametrize("v", ["A123456789", "a123456789", "F131104093"])
def test_tw_id_valid(v):
    assert valid_tw_id(v)


@pytest.mark.parametrize("v", ["A123456788", "A323456789", "1123456789", "A12345678", "Ａ123456789"])
def test_tw_id_invalid(v):
    assert not valid_tw_id(v)


def test_old_arc():
    assert valid_old_arc("AA00000009") and valid_old_arc("aa00000009")
    assert not valid_old_arc("AA00000008") and not valid_old_arc("AE00000009")


def test_luhn():
    assert luhn_valid("4111111111111111") and not luhn_valid("4111111111111112")
    assert not luhn_valid("4111-1111") and not luhn_valid("")


@pytest.mark.parametrize("v,ok", [("04595257", True), ("10458574", True),   # 後者走第 7 碼為 7 的 +1 規則
                                   ("04595258", False), ("1234567", False), ("0459525a", False)])
def test_ubn(v, ok):
    assert valid_ubn(v) is ok


def test_card_span_whole_valid():
    t = "pay 4111 1111 1111 1111 ok"
    assert card_span(t, 4, 23) == (4, 23)


def test_card_span_splits_trailing_digits():
    t = "pay 4111 1111 1111 1111 608"
    assert not luhn_valid("4111111111111111608")       # 前提：整串不通過
    s, e = card_span(t, 4, len(t))
    assert t[s:e] == "4111 1111 1111 1111"


def test_card_span_skips_leading_digits():
    t = "x 12 4111 1111 1111 1111"
    s, e = card_span(t, 2, len(t))
    assert t[s:e] == "4111 1111 1111 1111"


def test_card_span_never_cuts_inside_digits():
    t = "124111111111111111"                              # 無分隔符、前面黏數字
    assert card_span(t, 0, len(t)) is None


def test_card_span_none_when_no_luhn():
    assert card_span("4111111111111112", 0, 16) is None


def test_card_spans_takes_cards_after_leading_groups():
    t = "1500 4111 1111 1111 1111"
    assert [t[s:e] for s, e in card_spans(t, 0, len(t))] == ["4111 1111 1111 1111"]


def test_card_spans_multiple_cards_in_one_run():
    t = "4111 1111 1111 1111 77 5555 5555 5555 4444 9"
    assert [t[s:e] for s, e in card_spans(t, 0, len(t))] == [
        "4111 1111 1111 1111 77", "5555 5555 5555 4444"]  # 「1111 1111 1111 77」碰巧通過 Luhn，併入第一張


def test_card_spans_skips_candidates_not_card_layout():
    t = "2026 10 20 4111 1111 1111 1111"      # 「10 20 4111 1111 1111」通過 Luhn 但分段 2-2-4-4-4 不像卡號
    assert [t[s:e] for s, e in card_spans(t, 0, len(t))] == ["4111 1111 1111 1111"]


def test_card_spans_merges_overlapping_candidates():
    t = "x 4111 1111 1111 1111 77 y"          # 「1111 1111 1111 77」(4-4-4-2) 也通過 Luhn，與真卡號重疊
    assert [t[s:e] for s, e in card_spans(t, 2, len(t) - 2)] == ["4111 1111 1111 1111 77"]


def test_card_spans_long_zero_run_returns_union():
    t = "0000 " * 10_000
    assert card_spans(t, 0, len(t) - 1) == [(0, len(t) - 1)]


def test_card_spans_empty_and_bad_input():
    assert card_spans("4111111111111112", 0, 16) == []
    assert card_spans("124111111111111111", 0, 18) == []
    assert card_spans("abc", 0, 3) == [] and card_spans(None, 0, 1) == []


def test_unicode_decimal_digits_normalized_before_validation():
    fw = str.maketrans("0123456789", "０１２３４５６７８９")
    assert valid_tw_id("A" + "123456789".translate(fw))
    assert valid_old_arc("AA" + "00000009".translate(fw))
    assert luhn_valid("4111111111111111".translate(fw)) and not luhn_valid("4111111111111112".translate(fw))
    assert valid_ubn("04595257".translate(fw))
    t = "x " + "4111 1111 1111 1111".translate(fw)
    assert card_spans(t, 2, len(t)) == [(2, len(t))]
    assert not valid_tw_id("Ａ123456789")                  # 字母只認 ASCII
