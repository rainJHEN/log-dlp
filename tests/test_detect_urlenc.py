import pytest

from log_dlp import default_config, detect
from log_dlp.config import parse_config
from log_dlp.detector.urlenc import encoded_segments

CFG = default_config(env={})


def test_url_encoded_email():
    text = "GET /login?username=waynelawrence%40mail.example.edu.tw&x=1"
    f = [f for f in detect(text, CFG) if f.type == "email"]
    assert [text[x.start:x.end] for x in f] == ["waynelawrence%40mail.example.edu.tw"]


def test_url_encoded_id():
    assert any(f.type == "tw_id" for f in detect("q=%41123456789", CFG))  # %41 = 'A'


def test_plain_text_not_duplicated():
    assert len([f for f in detect("id A123456789", CFG) if f.type == "tw_id"]) == 1


def test_segments_split_on_delimiters_and_plus():
    text = 'a=b%40c.com&x=1 "q%20r+s"'
    assert encoded_segments(text) == [(2, 11, "b@c.com"), (17, 24, "q r s")]
    assert encoded_segments("no encoding here") == []
    assert encoded_segments("k=a+b&z") == [(2, 5, "a b")]


def test_plus_encoded_card_and_phone():
    text = "card=4111+1111+1111+1111"
    f = [f for f in detect(text, CFG) if f.type == "card_number"]
    assert [text[x.start:x.end] for x in f] == ["4111+1111+1111+1111"]
    text = "contact=0912+345+678"  # 不用 tel：tel 是「是個資」欄位名稱，會多一筆 context
    f = [f for f in detect(text, CFG) if f.type == "phone"]
    assert [text[x.start:x.end] for x in f] == ["0912+345+678"]


def test_off_type_skipped_in_segment():
    cfg = parse_config("builtin:\n  email: off\n", env={})
    assert not [f for f in detect("u=a%40b.example.com", cfg) if f.type == "email"]


def test_allow_pattern_checks_decoded_value():
    cfg = parse_config("allowlist:\n  patterns:\n    - 'a@b[.]example[.]com'\n", env={})
    assert not [f for f in detect("u=a%40b.example.com", cfg) if f.type == "email"]


def test_segment_inside_allow_field_dropped():
    cfg = parse_config("allowlist:\n  fields: [note]\n", env={})
    assert not detect("note=a%40b.example.com", cfg)


def test_encoded_segment_after_json_escaped_newline():
    import json
    from log_dlp import default_config, detect
    from log_dlp.redact import redact
    text = json.dumps({"msg": "ok\nA12345678%39"})
    assert "A12345678%39" not in redact(text, detect(text, default_config(env={})))[0]


def _masked(text, cfg=CFG):
    from log_dlp.redact import redact
    return redact(text, detect(text, cfg), cfg)[0]


def test_plus_only_segment_maps_exact_positions():
    # 只有 + 沒有 %XX：解碼等長，命中範圍對回原位置，不吃掉整個片段（後面的冒號要留著）
    text = "客服留言 from=name+tag@example.com: 你好"
    out = _masked(text)
    # 與沒有 + 的 email 一樣：mask_email 遮整個 name+tag 本地部分，冒號保留
    assert out == "客服留言 from=n***@example.com: 你好"
    emails = [text[f.start:f.end] for f in detect(text, CFG) if f.type == "email"]
    assert "name+tag@example.com" in emails
    assert all(not e.endswith(":") for e in emails)


def test_plus_in_chinese_sentence_masks_only_id():
    text = "我的身分證是A123456789，評價A+，謝謝"
    out = _masked(text)
    assert "A123456789" not in out
    assert out.endswith("，評價A+，謝謝") and out.startswith("我的身分證是")
    assert [text[f.start:f.end] for f in detect(text, CFG)] == ["A123456789"]


def test_percent_segment_keeps_whole_segment_span():
    text = "q=%41123456789+x"
    assert [(f.start, f.end) for f in detect(text, CFG) if f.type == "tw_id"] == [(2, 16)]


def test_plus_segment_fullwidth_and_custom_and_allowlist():
    # 全形折疊仍適用（Ａ１２３…）
    text = "x=Ａ１２３４５６７８９+ok"
    assert [(f.start, f.end) for f in detect(text, CFG) if f.type == "tw_id"] == [(2, 12)]
    # 自訂 pattern 在解碼後的文字上命中（+ 變成空白），範圍對回原位置
    cfg = parse_config("custom:\n  - name: emp\n    pattern: 'EMP [0-9]{4}'\n    action: mask\n", env={})
    text = "a=EMP+1234+z"
    assert [(f.start, f.end) for f in detect(text, cfg) if f.type == "emp"] == [(2, 10)]
    # 白名單比對解碼後的值
    cfg = parse_config("allowlist:\n  patterns:\n    - 'tag@example[.]com'\n", env={})
    text = "u=name+tag@example.com"
    assert [(f.start, f.end) for f in detect(text, cfg) if f.type == "email"] == [(2, len(text))]


# v0.6.3 #6：URL 編碼片段裡的「鍵=值」也用欄位名稱判斷（只加遮）
@pytest.mark.parametrize("text,expected", [
    ("q=password%3Dhunter2&x=1", "q=[REDACTED]&x=1"),
    ("h=Authorization%3A%20Bearer%20opaqueTok123&x=1", "h=[REDACTED]&x=1"),
    ("next=%2Fcb%3Ftoken%3DopaqueTok123&x=1", "next=[REDACTED]&x=1"),
    ("q=id_no%3DB98765&x=1", "q=[tw_id]&x=1"),  # 「是個資」欄位名稱：整個值當成該類型遮
])
def test_percent_segment_key_value_masks_whole_segment(text, expected):
    assert _masked(text) == expected


def test_percent_segment_custom_field_rule():
    cfg = parse_config("custom:\n  - {name: member_no, field: member_no, action: mask}\n", env={})
    text = "q=member_no%3DM123&x=1"
    assert [(f.type, text[f.start:f.end]) for f in detect(text, cfg)] == [("member_no", "member_no%3DM123")]


def test_plus_segment_key_value_maps_exact_positions():
    text = "msg=hi+password:+hunter2+bye"
    spans = [text[f.start:f.end] for f in detect(text, CFG) if f.type == "password"]
    assert "hunter2" in spans


def test_decoded_key_value_is_mask_only():
    # 片段裡的欄位不進白名單、不採用「不是個資」：允許的欄位名稱照遮，外層白名單仍然有效
    cfg = parse_config("allowlist:\n  fields: [password]\n", env={})
    assert "hunter2" not in _masked("q=password%3Dhunter2&x=1", cfg)
    cfg = parse_config("allowlist:\n  fields: [q]\n", env={})
    assert _masked("q=password%3Dhunter2&x=1", cfg) == "q=password%3Dhunter2&x=1"


def test_decoded_segment_without_sensitive_key_unchanged():
    assert _masked("q=color%3Dred&x=1") == "q=color%3Dred&x=1"
    assert _masked("q=a+b:+c&x=1") == "q=a+b:+c&x=1"


# v0.6.3 #7：只有 + 的片段裡用 + 拆開的號碼（+ 當成拿掉後再比對四種類型，範圍對回原文）
@pytest.mark.parametrize("text,type_,span", [
    ("contact=+886+912+345+678", "phone", "+886+912+345+678"),
    ("contact=0912+345+678", "phone", "0912+345+678"),
    ("contact=0912+345678", "phone", "0912+345678"),
    ("contact=+886+912345678", "phone", "+886+912345678"),
    ("x=4111+1111+1111+1111", "card_number", "4111+1111+1111+1111"),
    ("x=3782+822463+10005", "card_number", "3782+822463+10005"),        # AMEX 4-6-5
    ("x=4111+1111+1111+1111+003", "card_number", "4111+1111+1111+1111+003"),  # 19 位 4-4-4-4-3
    ("id=A12345+6789", "tw_id", "A12345+6789"),
    ("id=A1+2345+6789", "tw_id", "A1+2345+6789"),  # 身分證怎麼拆都可以（檢查碼把關）
    ("q=a+A1234+56789+b", "tw_id", "A1234+56789"),
    ("q=A80000+0014", "arc_id", "A80000+0014"),
    ("x=4111++1111++1111++1111", "card_number", "4111++1111++1111++1111"),
    ("x=Ａ１２３４５+６７８９", "tw_id", "Ａ１２３４５+６７８９"),
])
def test_plus_split_numbers(text, type_, span):
    assert [text[f.start:f.end] for f in detect(text, CFG) if f.type == type_] == [span]


def test_plus_split_masks_whole_span():
    # 範圍裡夾著 +，不是單一合格寫法：保留格式的遮法改成整段遮（只會多遮）
    assert _masked("contact=+886+912+345+678&x=1") == "contact=[phone]&x=1"
    assert _masked("id=A12345+6789&x=1") == "id=[tw_id]&x=1"
    # 「不是個資」欄位的放行只到第一個 + 為止（v0.6.1 的保守終點），跨過 + 的號碼照遮
    assert _masked("order_id=A12345+6789") == "order_id=[tw_id]"


@pytest.mark.parametrize("text", [
    "A+ 評價", "評價A+，謝謝", "1+1=2", "C++", "x=1+1", "q=a+b+c", "v=1.2+3",
    "id=A12345+6788",            # 檢查碼不對
    "q=xA12345+6789",            # 前面黏著英數字
    "x=Ａ１２３４５＋６７８９+ok",   # 全形 ＋ 不是 URL 編碼，不拿掉
    "q=訂單編號+A12345+6789",     # 句子的「不是個資」提示
    "n=1234+5678",               # 統編不在這次的類型裡
])
def test_plus_split_negative(text):
    assert _masked(text) == text


@pytest.mark.parametrize("text", [
    "ids=12345678+87654321", "q=123456+654321+111111", "contact=09+12345678",
])
def test_plus_split_odd_layouts_not_joined(text):
    # 新的「拿掉 +」接法只接受像真實號碼的分組：卡號 4-4-4-4／4-6-5／4-4-4-4-3，手機 09xx+xxx+xxx、+886+9xx+xxx+xxx
    assert _masked(text) == text


@pytest.mark.parametrize("sizes", [(8, 8), (6, 6, 6), (7, 7), (5, 5, 5), (3, 3, 3, 3, 3), (6, 7), (2, 8)])
def test_plus_join_path_skips_odd_layouts(sizes):
    # 只看新的接法（_plus_joined）：一般用 + 串起來的數字清單不因拿掉 + 而多出卡號、手機
    # （+ 解碼成空白後的空白分組卡號規則也只認像卡號的分段，見 test_plus_segment_odd_layouts_now_pass）
    import random

    from log_dlp.detector import _plus_joined
    rng = random.Random(sum(sizes) * 31 + len(sizes))
    for _ in range(1500):
        seg = "+".join(str(rng.randrange(10 ** (n - 1), 10 ** n)) for n in sizes)
        assert [f.type for f, _ in _plus_joined(seg, CFG) if f.type in ("card_number", "phone")] == [], seg


def test_plus_segment_card_layout_still_masked():
    text = "x=4111+1111+1111+1111"
    assert "4111+1111" not in _masked(text) and "1111+1111" not in _masked(text)


@pytest.mark.parametrize("text", [
    # v0.7.1（9-4）以前碰巧通過 Luhn 就遮；分段不像卡號（每段 4 碼、4-6-5、4-6-4）就不再當成卡號
    "x=411+1111111+111111", "x=4111+11111111+1111",
    "ids=58121821+97514212", "ids=59901259+72957381", "ids=898936+935869+175425", "ids=714613+103547+724929",
    "ids=9073504+8927877", "ids=5625082+2544734", "ids=78445+69446+73983", "ids=48144+71614+62925",
])
def test_plus_segment_odd_layouts_now_pass(text):
    assert _masked(text) == text
