import pytest

from log_dlp.detector.context import (
    CONTEXT_TYPES, DEFAULT_NOT_SENSITIVE, DEFAULT_SENSITIVE, build_rules, combine, field_hint, key_hint, normalize_key,
    text_hint,
)

R = build_rules()


def test_defaults():
    assert CONTEXT_TYPES == frozenset({"tw_id", "arc_id", "card_number", "phone"})
    assert set(DEFAULT_SENSITIVE.values()) == CONTEXT_TYPES
    assert "order_id" in DEFAULT_NOT_SENSITIVE and DEFAULT_SENSITIVE["身分證"] == "tw_id"
    for generic in ("id", "no", "number"):
        assert generic not in DEFAULT_SENSITIVE and generic not in DEFAULT_NOT_SENSITIVE


def test_normalize_key():
    assert normalize_key("Order_ID") == normalize_key("order-id") == normalize_key("order.id") == "orderid"
    assert normalize_key(" order id ") == "orderid" and normalize_key("身分證") == "身分證"


@pytest.mark.parametrize("key,exp", [
    ("id_no", ("sensitive", "tw_id")), ("ID-NO", ("sensitive", "tw_id")), ("nationalId", ("sensitive", "tw_id")),
    ("card_no", ("sensitive", "card_number")), ("mobile", ("sensitive", "phone")), ("arc_no", ("sensitive", "arc_id")),
    ("order_id", ("not_sensitive", None)), ("OrderID", ("not_sensitive", None)), ("version", ("not_sensitive", None)),
    ("log", None), ("message", None), ("id", None), (None, None),
    ("telephone_book", None), ("idnox", None), ("", None),
])
def test_key_hint(key, exp):
    assert key_hint(key, R) == exp


@pytest.mark.parametrize("text,exp", [
    ("訂單編號 A123456789", ("not_sensitive", None)),
    ("客戶身分證：A123456788", ("sensitive", "tw_id")),
    ("order id A123456789", ("not_sensitive", None)),
    ("reorder A123456789", None),                       # 提示詞是另一個字的一部分
    ("身分證" + "x" * 20 + " A123456788", None),           # 超出視窗
    ("訂單編號 客戶身分證 A123456788", ("sensitive", "tw_id")),   # 取最靠近
    ("ORDER-ID A123456789", ("not_sensitive", None)),
    ("OrderID: A123456789", ("not_sensitive", None)),
    ("telephone_book A123456789", None),
    ("idnox A123456789", None),
    ("xxxxxxxxxxreorder A123456789", None),             # 視窗起點切在字中間也不命中
    ("身分證 訂單編號 A123456789", ("not_sensitive", None)),
    ("ID_NO A123456788", ("sensitive", "tw_id")),
    ("A123456788", None),
])
def test_text_hint(text, exp):
    assert text_hint(text, text.index("A12"), R) == exp


def test_text_hint_window_boundary():
    # 詞的結尾到號碼開頭剛好 10 個字元仍算，11 個不算
    assert text_hint("身分證" + " " * 10 + "A123456788", 13, R) == ("sensitive", "tw_id")
    assert text_hint("身分證" + " " * 11 + "A123456788", 14, R) is None
    assert text_hint("身分證" + " " * 11 + "A123456788", 14, build_rules(window=11)) == ("sensitive", "tw_id")


def test_text_hint_same_end_prefers_sensitive():
    r = build_rules(add_sensitive={"單號": "phone"})
    assert text_hint("物流單號 0912345678", 5, r) == ("sensitive", "phone")


def test_disabled_rules_give_no_hint():
    r = build_rules(enabled=False)
    assert key_hint("id_no", r) is None and text_hint("身分證 A123456788", 4, r) is None


def test_user_add_and_disable():
    r = build_rules(add_sensitive={"員工身分證": "tw_id"}, add_not_sensitive=("shipment_no",), disable=("version", "手機"))
    assert key_hint("shipment-no", r) == ("not_sensitive", None) and key_hint("version", r) is None
    assert text_hint("員工身分證 A123456788", 6, r) == ("sensitive", "tw_id")
    assert text_hint("手機 0912345678", 3, r) is None


def test_disable_normalized_and_both_lists():
    r = build_rules(disable=("ID-NO", "Order ID"))
    assert key_hint("id_no", r) is None and key_hint("order_id", r) is None
    assert text_hint("order id A123456789", 9, r) is None


def test_disable_everything_gives_no_regex():
    r = build_rules(disable=tuple(DEFAULT_SENSITIVE) + DEFAULT_NOT_SENSITIVE)
    assert r.sensitive_re is None and r.not_sensitive_re is None
    assert text_hint("身分證 A123456788", 4, r) is None


def test_combine():
    assert combine(("not_sensitive", None), ("sensitive", "phone")) == ("sensitive", "phone")
    assert combine(None, ("not_sensitive", None)) == ("not_sensitive", None) and combine(None, None) is None
    assert combine(("sensitive", "tw_id"), ("sensitive", "phone")) == ("sensitive", "tw_id")
    assert combine() is None


@pytest.mark.parametrize("text", ["perſonal_id 0912345678", "ſku 0912345678", "sKu 0912345678", "Kard_no 0912345678"])
def test_text_hint_ascii_case_only(text):
    # ſ（U+017F）、K（U+212A）在 Unicode 不分大小寫時會等同 s、k，不得因此命中
    assert text_hint(text, text.index("0912"), R) is None


@pytest.mark.parametrize("key", ["perſonal_id", "ſku", "sKu"])
def test_key_hint_ascii_case_only(key):
    assert key_hint(key, R) is None


@pytest.mark.parametrize("text,exp", [
    ("訂單編號 12345 聯絡 0912345678", None),
    ("訂單編號 １２ 0912345678", None),                 # 全形數字同樣算
    ("身分證 7 0912345678", None),
    ("訂單編號 A123456789", ("not_sensitive", None)),
    ("身分證：A123456788", ("sensitive", "tw_id")),
    ("身分證 12 電話 0912345678", ("sensitive", "phone")),
])
def test_text_hint_no_digits_between(text, exp):
    idx = text.index("0912") if "0912" in text else text.index("A12")
    assert text_hint(text, idx, R) == exp


@pytest.mark.parametrize("text", ["order  id A123456789", "order_\t id A123456789", "order _-. id A123456789"])
def test_text_hint_separator_runs(text):
    assert text_hint(text, text.index("A12"), R) == ("not_sensitive", None)


def test_text_hint_long_separator_run_inside_window():
    r = build_rules(window=30)
    text = "order" + " " * 20 + "id A123456789"
    assert text_hint(text, text.index("A12"), r) == ("not_sensitive", None)


def test_sensitive_hint_always_has_type():
    import itertools
    for text in itertools.chain(DEFAULT_SENSITIVE, (h.upper() for h in DEFAULT_SENSITIVE)):
        h = text_hint(text + " 0912345678", len(text) + 1, R)
        assert h is not None and h[0] == "sensitive" and h[1] in CONTEXT_TYPES


def test_ideographic_space_separator():
    assert normalize_key("order　id") == "orderid" and key_hint("order　id", R) == ("not_sensitive", None)
    text = "order　id A123456789"
    assert text_hint(text, text.index("A12"), R) == ("not_sensitive", None)


def test_text_hint_many_hints_is_fast():
    import time
    r = build_rules(window=50, add_not_sensitive=tuple(f"hint_{i:04d}_x" for i in range(1000)))
    text = ("abc def_ghi-jkl " * 3200)[:50_000]
    t0 = time.perf_counter()
    for k in range(500):
        text_hint(text, 1000 + k * 97, r)
    assert time.perf_counter() - t0 < 3
    seps = " _-." * 12_500
    t0 = time.perf_counter()
    for k in range(500):
        text_hint(seps, 1000 + k * 97, r)
    assert time.perf_counter() - t0 < 3


def test_hint_starting_before_window_with_long_separator_run():
    r = build_rules(window=30)
    text = "xx order" + " " * 25 + "id A123456789"     # 詞的開頭在視窗外，結尾在視窗內
    assert text_hint(text, text.index("A12"), r) == ("not_sensitive", None)
    text = "xreorder" + " " * 25 + "id A123456789"
    assert text_hint(text, text.index("A12"), r) is None


def test_text_hint_skip_ignores_matches_inside_ranges():
    t = "身分證 phone=A123456788"
    assert text_hint(t, 10, R) == ("sensitive", "phone")
    assert text_hint(t, 10, R, skip=((4, 9),)) == ("sensitive", "tw_id")   # 鍵 phone 不算，往前找到身分證
    assert text_hint("phone=A123456788", 6, R, skip=((0, 5),)) is None
    assert text_hint("phone=A123456788", 6, R, skip=((0, 3),)) == ("sensitive", "phone")  # 只部分重疊仍採用


@pytest.mark.parametrize("text", [
    "訂單編號\nA123456789", "身分證\nA123456788", "訂單編號\r\nA123456789", "身分證\rA123456788",
    "order\nid A123456789",                              # 詞本身跨行也不算
])
def test_text_hint_does_not_cross_line_break(text):
    assert text_hint(text, text.index("A12"), R) is None


def test_text_hint_same_line_after_break_unchanged():
    assert text_hint("x\n訂單編號 A123456789", 7, R) == ("not_sensitive", None)
    assert text_hint("x\r\n身分證 A123456788", 7, R) == ("sensitive", "tw_id")


@pytest.mark.parametrize("hint", ["身份證", "身份證字號", "身份證號"])
def test_builtin_sensitive_includes_variant_character(hint):
    assert DEFAULT_SENSITIVE[hint] == "tw_id"
    assert key_hint(hint, R) == ("sensitive", "tw_id")
    text = f"客戶{hint}：A123456788"
    assert text_hint(text, text.index("A12"), R) == ("sensitive", "tw_id")


def test_non_context_types_become_field_words():
    r = build_rules(add_sensitive={"pin": "password", "病患身分證": "tw_id", "emp_no": "員工編號"})
    assert r.field_words == {"pin": "password", "empno": "員工編號"}
    assert r.field_words_display == {"pin": "password", "emp_no": "員工編號"}
    assert "pin" not in r.sensitive and r.sensitive["病患身分證"] == "tw_id"
    assert text_hint("pin 1234", 4, r) is None          # 句子裡寫了不算


def test_field_hint_whole_name_only_and_follows_enabled():
    r = build_rules(add_sensitive={"pin": "password"})
    assert field_hint("PIN", r) == "password" and field_hint("new_pin", r) is None
    assert field_hint("pin", build_rules(enabled=False, add_sensitive={"pin": "password"})) is None


def test_disable_builtin_keyword():
    r = build_rules(disable=("password", "api_key"))
    assert r.keyword_off == frozenset({"password", "apikey"})


@pytest.mark.parametrize("name", ["Password", "API-Key", "x.y_z w", "ＡＢ　ｃｄ", "a　B", "身分證_字號", "KK"])
def test_builtin_normalize_matches_normalize_key(name):
    from log_dlp.detector.builtin import _normalize
    assert _normalize(name) == normalize_key(name)
