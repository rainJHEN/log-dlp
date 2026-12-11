import time

import pytest

from log_dlp import default_config, detect
from log_dlp.config import parse_config
from log_dlp.redact import redact

CFG = default_config(env={})
OFF = parse_config("detection:\n  checksum: false\n", env={})


def got(text, cfg=CFG):
    return {(f.type, text[f.start:f.end], f.detector) for f in detect(text, cfg)}


def test_valid_ids_detected_with_checksum_detector():
    t = "id A123456789 arc AA00000009 card 4111-1111-1111-1111 ubn 04595257"
    assert {("tw_id", "A123456789", "checksum"), ("arc_id", "AA00000009", "checksum"),
            ("card_number", "4111-1111-1111-1111", "checksum"), ("ubn", "04595257", "checksum")} <= got(t)


@pytest.mark.parametrize("t", ["order A123456788", "v1 20261019", "ts 1792423745123", "ubn 04595258",
                               "user_id12345678", "order12345678"])
def test_invalid_lookalikes_pass_through(t):
    assert not [f for f in detect(t, CFG) if f.type in ("tw_id", "arc_id", "card_number", "ubn")]


def test_lowercase_and_url_encoded_still_validated():
    assert ("tw_id", "a123456789", "checksum") in got("id a123456789")
    assert any(f.type == "tw_id" for f in detect("q=%41123456789", CFG))
    assert not any(f.type == "tw_id" for f in detect("q=%41123456788", CFG))


def test_card_cvv_split_and_keyword_cvv():
    t = "pay 4111 1111 1111 1111 608"
    assert ("card_number", "4111 1111 1111 1111", "checksum") in got(t)
    out, _ = redact(t, detect(t, CFG))
    assert out == "pay **** **** **** 1111 608"          # CVV 無鍵名：原樣（規格第 3 節）
    t2 = "card=4111111111111111 cvv=608"
    out2, _ = redact(t2, detect(t2, CFG))
    assert "608" not in out2 and out2.count("1111") == 1


def test_two_cards_mixed_separators():
    t = "a 4111-1111 1111-1111 b 5555 5555 5555 4444"
    cards = sorted(v for ty, v, _ in got(t) if ty == "card_number")
    assert cards == ["4111-1111 1111-1111", "5555 5555 5555 4444"]


def test_ubn_boundaries():
    assert not [f for f in detect("x 104585741 y", CFG) if f.type == "ubn"]   # 9 位數字中的 8 位不算


def test_checksum_off_reproduces_round_one():
    assert ("tw_id", "A123456788", "regex") in got("order A123456788", OFF)
    assert not [f for f in detect("ubn 04595257", OFF) if f.type == "ubn"]
    assert ("card_number", "4111 1111 1111 1111 608", "regex") in got("pay 4111 1111 1111 1111 608", OFF)


@pytest.mark.parametrize("t,card", [
    ("amount 1500 4111 1111 1111 1111", "4111 1111 1111 1111"),
    ("amt 1500-4111-1111-1111-1111 ok", "4111-1111-1111-1111"),
    ("n 1234 4111 1111 1111 1111 9", "4111 1111 1111 1111"),
])
def test_card_after_other_digit_groups(t, card):
    assert [(ty, v, d) for ty, v, d in got(t) if ty == "card_number"] == [("card_number", card, "checksum")]


def test_card_overlapping_chance_candidate_not_card_layout():
    # 「10 20 4111 1111 1111」碰巧通過 Luhn，但分段 2-2-4-4-4 不像卡號，不算；真正的卡號照常留後四碼
    t = "2026 10 20 4111 1111 1111 1111"
    out, _ = redact(t, detect(t, CFG))
    assert out == "2026 10 20 **** **** **** 1111"


# 9-4：數字中間有空白、+ 或 - 時，分段要像真卡號才算（每段 4 碼、最後一段 1～4 碼，或 4-6-5、4-6-4）
@pytest.mark.parametrize("t", ["ids=11112222 33334444", "ids=11112222+33334444", "ids=11112222-33334444",
                               "x 411111 1111111111 y"])
def test_split_digits_not_card_layout_pass_through(t):
    assert redact(t, detect(t, CFG))[0] == t


@pytest.mark.parametrize("t,card", [
    ("4111 1111 1111 1111", "4111 1111 1111 1111"),
    ("card=4111+1111+1111+1111", None),                                 # 網址的 + 解碼成空白
    ("pay 3782 822463 10005 ok", "3782 822463 10005"),                  # 美國運通 4-6-5
    ("pay 3056 930902 5904 ok", "3056 930902 5904"),                    # 大來卡 4-6-4
    ("pay 4111111111111111 ok", "4111111111111111"),                    # 不分段照舊
])
def test_card_layouts_still_masked(t, card):
    if card is not None:
        assert ("card_number", card, "checksum") in got(t)
    assert "1111 1111" not in redact(t, detect(t, CFG))[0] and "4111+" not in redact(t, detect(t, CFG))[0]


@pytest.mark.parametrize("t", ["卡號 11112222 33334444", "card_no=11112222+33334444", '{"card_no": "11112222 33334444"}',
                               "卡號 11112222+33334444", "卡號 41111111+11111111", "信用卡 4111+1111+11111111"])
def test_split_digits_with_card_hint_still_masked(t):
    import re
    out = redact(t, detect(t, CFG))[0]
    assert not re.search(r"\d{4}", out), out


def test_split_digits_checksum_off_unchanged():
    t = "ids=11112222 33334444"
    assert redact(t, detect(t, OFF))[0] != t


def test_two_cards_in_one_digit_run():
    t = "x 4111 1111 1111 1111 77 5555 5555 5555 4444 9 y"   # 「1111 1111 1111 77」碰巧通過 Luhn
    cards = sorted(v for ty, v, _ in got(t) if ty == "card_number")
    assert cards == ["4111 1111 1111 1111 77", "5555 5555 5555 4444"]    # 重疊候選在偵測端合併成聯集
    out, _ = redact(t, detect(t, CFG))
    assert "4111" not in out and "5555" not in out and "1111 1111" not in out
    assert out == "x **** **** **** **11 77 **** **** **** 4444 9 y"


def test_separate_cards_keep_last4_each():
    t = "a 4111 1111 1111 1111 and 5555 5555 5555 4444 b"
    assert redact(t, detect(t, CFG))[0] == "a **** **** **** 1111 and **** **** **** 4444 b"


def test_long_digit_run_is_fast():
    t = "1 " * 25_000
    begin = time.perf_counter()
    detect(t, CFG)
    assert time.perf_counter() - begin < 2


def test_long_luhn_run_merged_and_fast():
    t = "0000 " * 10_000                                  # 每個起點都有多個通過 Luhn、分段像卡號的候選
    begin = time.perf_counter()
    fs = detect(t, CFG)
    out, _ = redact(t, fs)
    assert time.perf_counter() - begin < 0.3
    assert len([f for f in fs if f.type == "card_number"]) == 1
    assert out == "[card_number] "


def test_ubn_report_does_not_change_redaction():
    t = "mail 04595257@example.com"
    assert redact(t, detect(t, CFG))[0] == redact(t, detect(t, OFF))[0] == "mail 0***@example.com"
    t2 = "card 55555555 55554444"
    assert ("ubn", "55555555", "checksum") in got(t2)                  # 前提：前半段通過統編檢查碼
    assert redact(t2, detect(t2, CFG))[0] == t2                         # 統編只記錄；8+8 分段不像卡號（9-4）


def test_allow_pattern_matches_final_card_span():
    cfg = parse_config("allowlist:\n  patterns: ['4111 1111 1111 1111']\n", env={})
    assert not [f for f in detect("pay 4111 1111 1111 1111 608", cfg) if f.type == "card_number"]


def test_key_rules_ignore_checksum():
    cfg = parse_config("custom:\n  - {name: id_card, field: id_no, action: mask}\n", env={})
    assert ("id_card", "A123456788", "custom") in got("id_no=A123456788", cfg)


def test_ubn_after_letters_not_detected():
    assert not [f for f in detect("order04595257", CFG) if f.type == "ubn"]


def test_ip_report_still_downgrades_email_format():
    t = "1.2.3.4@x.com"
    assert redact(t, detect(t, OFF))[0] == redact(t, detect(t, CFG))[0] == "[email]"
    assert redact("04595257@example.com", detect("04595257@example.com", CFG))[0] == "0***@example.com"


_FW = str.maketrans("0123456789", "０１２３４５６７８９")


def fw(s):
    return s.translate(_FW)


@pytest.mark.parametrize("card", ["4111 1111 1111 1111", "4111111111111111"])
def test_full_width_valid_card_detected_and_masked(card):
    t = f"pay {fw(card)} ok"
    assert ("card_number", fw(card), "checksum") in got(t)
    out, _ = redact(t, detect(t, CFG))
    masked = "".join("*" if c.isdigit() else c for c in card[:-4])
    assert out == f"pay {masked}{fw('1111')} ok"


def test_full_width_valid_ids_detected():
    assert ("tw_id", "A1" + fw("23456789"), "checksum") in got("id A1" + fw("23456789"))
    assert ("arc_id", "AA" + fw("00000009"), "checksum") in got("arc AA" + fw("00000009"))


def test_full_width_invalid_card_passes_through():
    assert detect("pay " + fw("4111111111111112"), CFG) == []      # 也不能從中間切出統編


def test_full_width_ubn_boundaries():
    assert ("ubn", fw("04595257"), "checksum") in got("ubn " + fw("04595257"))
    assert not [f for f in detect("x " + fw("104585741") + " y", CFG) if f.type == "ubn"]
