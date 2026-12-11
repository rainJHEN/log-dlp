import json
import time

from log_dlp import default_config, detect
from log_dlp.config import parse_config
from log_dlp.pipeline import process
from log_dlp.redact import redact

CFG = default_config(env={})
OFF = parse_config("context:\n  enabled: false\n", env={})


def red(text, cfg=CFG, key=None):
    return redact(text, detect(text, cfg, key=key))[0]


def test_sensitive_key_masks_invalid_and_non_shape_values():
    assert red("id_no=A123456788 ok") == "id_no=[tw_id] ok"
    assert red("A123456788", key="id_no") == "[tw_id]"
    assert red('{"id_no": "hello"}') == '{"id_no": "[tw_id]"}'
    assert red("card_no=4111 1111 1111 1111") == "card_no=**** **** **** 1111"      # 合格卡號保留格式
    assert red("phone=0912-345-678") == "phone=09**-***-678"


def test_not_sensitive_key_releases_valid_numbers():
    assert red("order_id=A123456789 x") == "order_id=A123456789 x"
    assert red("A123456789", key="tracking_no") == "A123456789"
    assert red("order_id=A123456789 mail=a@b.com") == "order_id=A123456789 mail=a***@b.com"   # 其他類型照常


def test_plain_log_key_does_not_block():
    assert red("id_no=A123456788", key="log") == "id_no=[tw_id]"


def test_pipeline_non_string_and_nested_values():
    out = process({"card_no": 4111111111111111, "id_no": {"v": "A123456788"}, "order_id": "A123456789"}, CFG).redacted_record
    assert "4111111111111111" not in json.dumps(out) and "A123456788" not in json.dumps(out)
    assert out["order_id"] == "A123456789"


def test_off_type_and_disabled_context():
    cfg = parse_config("builtin:\n  tw_id: off\n", env={})
    assert red("id_no=A123456788", cfg) == "id_no=A123456788"
    assert red("id_no=A123456788", OFF) == "id_no=A123456788"          # 第二輪行為：檢查碼錯 → 放行
    assert red("order_id=A123456789", OFF) == "order_id=[tw_id]"


def test_context_finding_detector_and_type():
    fs = detect("id_no=hello", CFG)
    assert [(f.type, f.detector, f.start, f.end) for f in fs] == [("tw_id", "context", 6, 11)]


def test_innermost_hint_key_wins():
    # 內層 order_id 放行；外層 id_no 整段遮
    assert red('{"order_id": "A123456789"}', key="id_no") == "[tw_id]"
    assert red('order_id={"v": "A123456789"}') == 'order_id={"v": "A123456789"}'
    # 不是提示詞的內層鍵不阻擋外層的「不是個資」
    assert red('{"order_id": {"msg": "A123456789"}}') == '{"order_id": {"msg": "A123456789"}}'
    # 外層「不是個資」、內層「是個資」：內層照遮
    assert red('{"order_id": {"phone": "x"}}') == '{"order_id": {"phone": "[phone]"}}'


def test_not_sensitive_keeps_keyword_custom_and_other_types():
    cfg = parse_config("custom:\n  - name: emp\n    pattern: 'E\\d{5}'\n    action: mask\n", env={})
    assert red("order_id=E12345", cfg) == "order_id=[emp]"
    assert red("x", key="order_id") == "x"
    assert red('{"order_id": {"password": "A123456789"}}') == '{"order_id": {"password": "[REDACTED]"}}'
    assert red("order_id=192.168.0.1") == "order_id=192.168.0.1"   # ip 為 report，不受上下文影響
    fs = detect("order_id=192.168.0.1", CFG)
    assert [f.type for f in fs] == ["ip"]


def test_not_sensitive_only_releases_hits_inside_value():
    # 無引號值在空白處結束，卡號延伸到值外 → 不放行（fail-closed）
    assert red("order_id=4111 1111 1111 1111") == "order_id=**** **** **** 1111"
    assert red("order_id=A123456789 A123456789") == "order_id=A123456789 [tw_id]"


def test_pipeline_hint_key_values():
    out = process({"id_no": "hello", "order_id": 12}, CFG).redacted_record
    assert out["id_no"] == "[tw_id]" and out["order_id"] == 12
    out = process({"phone": 912345678}, CFG).redacted_record
    assert out["phone"] == "[phone]"


def test_disabled_context_pipeline_matches_round2():
    out = process({"id_no": {"v": "A123456788"}, "card_no": 1234}, OFF).redacted_record
    assert out["id_no"] == {"v": "A123456788"} and out["card_no"] == 1234


def test_non_ascii_key_folding_does_not_release():
    # K（Kelvin，U+212A）經 str.lower 會變成 k，記錄鍵不得因此成為 sku
    assert red("A123456789", key="SKU") == "[tw_id]"


def test_many_hint_keys_scale():
    text = " ".join(f"order_id=A123456789 id_no=x{i}" for i in range(5000))
    t = time.perf_counter()
    out = red(text)
    assert time.perf_counter() - t < 5
    assert "A123456789" in out and "x1" not in out


def test_not_sensitive_unterminated_value_uses_conservative_end():
    # 引號／括號沒結尾時，fail-closed 終點延伸到行尾；放行只用保守終點，後面的個資照遮
    out = red('order_id="abc, user A123456789 card 4111111111111111 tel 0912345678')
    assert "A123456789" not in out and "4111111111111111" not in out and "0912345678" not in out
    out = red("order_id=[1, user: A123456789, 0912345678")
    assert "A123456789" not in out and "0912345678" not in out
    assert "A123456789" not in red('ts=1 order_id="7 name=x uid=A123456789')
    # 有結尾的引號照常放行整個值
    assert red('order_id="A123456789 B123456780"') == 'order_id="A123456789 B123456780"'


def test_kelvin_in_text_ignores_not_sensitive_text_keys():
    assert red("sKu=A123456789") == "sKu=[tw_id]"
    assert red("sKu=A123456789 id_no=x") == "sKu=[tw_id] id_no=[tw_id]"   # 是個資的提示不受影響
    assert red("sKu=1 order_id=A123456789") == "sKu=1 order_id=[tw_id]"


def test_sentence_not_sensitive():
    assert red("訂單編號 A123456789 已出貨") == "訂單編號 A123456789 已出貨"
    assert red("order id: A123456789") == "order id: A123456789"
    assert red("訂單編號 A123456789", key="log") == "訂單編號 A123456789"


def test_sentence_sensitive_masks_typo():
    assert red("客戶身分證：A123456788 驗證失敗") == "客戶身分證：[tw_id] 驗證失敗"
    assert red("卡號 4111 1111 1111 1112") != "卡號 4111 1111 1111 1112"
    assert "1111 1112" not in red("卡號 4111 1111 1111 1112")


def test_sentence_sensitive_any_type_and_short_card():
    assert red("手機 A123456788") == "手機 [tw_id]"                # 提示類型與偵測類型不同仍遮
    assert red("卡號末四碼 1234") == "卡號末四碼 1234"              # 長相不符不處理


def test_window_and_nearest():
    far = "身分證" + "，" * 15 + "A123456788"
    assert red(far) == far
    assert red("訂單編號 客戶身分證 A123456788") == "訂單編號 客戶身分證 [tw_id]"


def test_both_hints_sensitive_wins():
    assert red("order_id=身分證A123456789") == "order_id=身分證[tw_id]"


def test_url_encoded_sentence():
    assert "A123456788" not in red("q=%E8%BA%AB%E5%88%86%E8%AD%89+A123456788")


def test_unrelated_types_unchanged():
    t = "訂單編號 user@example.com 04595257 1.2.3.4"
    assert red(t) == red(t, OFF)


def test_encoded_sentence_hint_beats_outer_not_sensitive_key():
    # Task 3 note：外層 order_id「不是個資」，解碼後的 id_no 為「是個資」→ 以是個資為準
    assert "A123456788" not in red("order_id=x%26id_no%3DA123456788")
    assert "A123456789" not in red("order_id=x%26id_no%3DA123456789")
    fs = detect("order_id=x%26id_no%3DA123456788", CFG)
    assert [(f.type, f.detector, f.start, f.end) for f in fs] == [("tw_id", "context", 9, 31)]


def test_sentence_in_plain_log_fields():
    out = process({"log": "訂單編號 A123456789 已出貨", "m": "身分證 A123456788"}, CFG).redacted_record
    assert out["log"] == "訂單編號 A123456789 已出貨" and "A123456788" not in out["m"]
    assert red('msg="身分證 A123456788"') == 'msg="身分證 [tw_id]"'


def test_sentence_card_longer_than_19_digits_masks_whole_run():
    assert red("卡號 4111111111111111 1234") == "卡號 [card_number]"     # 卡號直接接 CVV：整段
    assert red("卡號 41111111111111121234") == "卡號 [card_number]"


def test_sentence_valid_number_keeps_round2_detector():
    fs = detect("身分證 A123456789", CFG)
    assert [(f.type, f.detector) for f in fs] == [("tw_id", "checksum")]


def test_sentence_off_type_and_disabled_context():
    cfg = parse_config("builtin:\n  tw_id: off\n", env={})
    assert red("身分證 A123456788", cfg) == "身分證 A123456788"
    assert red("身分證 A123456788", OFF) == "身分證 A123456788"
    assert red("訂單編號 A123456789", OFF) == "訂單編號 [tw_id]"


def test_sentence_hints_scale():
    text = "訂單編號 A123456789 " * 3125            # 50,000 字
    t = time.perf_counter()
    out = red(text)
    assert time.perf_counter() - t < 2
    assert out == text
    text = ("身分證 1 卡號 22 手機 3 " * 4000)[:50000]
    t = time.perf_counter()
    red(text)
    assert time.perf_counter() - t < 2


def test_sentence_not_sensitive_inside_hint_key_value_defers_to_key():
    # 號碼在命中提示詞的欄位值內：由欄位名稱判斷，句子的「不是個資」（常就是該鍵本身）不採用
    assert red("order_id=4111 1111 1111 1111") == "order_id=**** **** **** 1111"
    assert "A123456789" not in red('order_id="訂單編號 A123456789')            # 沒結尾的引號不放行
    assert red("order_id=x 訂單編號 A123456789") == "order_id=x 訂單編號 A123456789"  # 值外照句子判斷


def test_sensitive_key_text_is_not_reread_as_sentence_hint():
    # 「是個資」欄位：鍵本身不再當成值內號碼的句子提示，整個值照鍵名指定的類型遮（規格 4.1）
    assert red("phone=A123456788") == "phone=[phone]"
    assert red("tel=A123456788 status=ok") == "tel=[phone] status=ok"
    assert red('{"phone": "A123456788"}') == '{"phone": "[phone]"}'
    fs = detect("phone=A123456788", CFG)
    assert [(f.type, f.detector) for f in fs] == [("phone", "context")]
    # 值內另有的句子提示照常適用；值外的號碼仍可用該鍵當句子提示
    assert "A123456788" not in red("phone=身分證A123456788")
    assert any(f.type == "tw_id" for f in detect("phone=身分證A123456788", CFG))
    assert red("phone=x A123456788") == "phone=[phone] [tw_id]"


def test_unquoted_not_sensitive_value_release_stops_at_punctuation():
    # 無引號的「不是個資」值：放行只到第一個非 [A-Za-z0-9_.-] 字元，後面的號碼照遮
    for text, number in [
        ("order_id=123|user=0912345678", "0912345678"),
        ("order_id=A1，客戶A123456789", "A123456789"),
        ("order_id=A1、A123456789", "A123456789"),
        ("txn_id=1:4111111111111111", "4111111111111111"),
        ("tracking_no=T9/0912345678", "0912345678"),
    ]:
        assert number not in red(text), text
        assert number not in red(text, OFF), text
    assert red("order_id=A123456789 x") == "order_id=A123456789 x"
    assert red("order_id=4111 1111 1111 1111") == "order_id=**** **** **** 1111"


def test_card_key_keeps_last4_only_for_exactly_one_valid_card():
    # 卡號＋CVV：後四碼會是 CVV，整值改為 mask
    assert red('card_no="4111111111111111803"') == 'card_no="[card_number]"'
    assert red("card_no=4111 1111 1111 1111") == "card_no=**** **** **** 1111"
    assert red("card_no=12345") == "card_no=[card_number]"


def full(text, cfg=CFG):
    return redact(text, detect(text, cfg), cfg)[0]


def test_card_key_unquoted_digit_groups_mask_whole_run():
    # 無引號值在空白處結束：卡號欄位的值開頭是一串數字群組時，遮整串
    assert full("card_no=4111 1111 1111 1112") == "card_no=[card_number]"
    assert full("card_no=4111 1111 1111 1112 next=1") == "card_no=[card_number] next=1"
    assert full("card_no=4111 1111 1111 1111") == "card_no=**** **** **** 1111"
    assert full("card_no=4111-1111-1111-1112") == "card_no=[card_number]"
    assert full('{"card_no": "4111 1111 1111 1112"}') == '{"card_no": "[card_number]"}'
    assert full("card_number=4111 1111 1111 1112") == "card_number=[card_number]"
    assert full("pan: 4111 1111 1111 1112") == "pan: [card_number]"
    assert full("卡號=4111 1111 1111 1112") == "卡號=[card_number]"
    assert full('"卡號": 4111 1111 1111 1112') == '"卡號": [card_number]'


def test_card_key_unquoted_digit_groups_disabled_context_unchanged():
    assert full("card_no=4111 1111 1111 1112", OFF) == "card_no=4111 1111 1111 1112"
    assert full("card_no=4111 1111 1111 1112 next=1", OFF) == "card_no=4111 1111 1111 1112 next=1"
    assert full("card_no=4111 1111 1111 1111", OFF) == "card_no=**** **** **** 1111"


def test_sentence_hint_on_previous_line_has_no_effect():
    assert red("訂單編號\nA123456789") == "訂單編號\n[tw_id]"
    assert red("身分證\nA123456788") == "身分證\nA123456788"
    assert red("ok\n訂單編號 A123456789") == "ok\n訂單編號 A123456789"
    assert red("ok\n身分證 A123456788") == "ok\n身分證 [tw_id]"


def test_variant_character_id_hint_masks_typo():
    assert red("客戶身份證 A123456788 驗證失敗") == "客戶身份證 [tw_id] 驗證失敗"
    assert red("身份證字號=A123456788") == "身份證字號=[tw_id]"


def test_chinese_card_hint_with_cvv_masks_whole_value():
    # 卡號＋CVV：中文欄位名稱與句子提示也不保留後四碼（否則露出 CVV）
    assert red('{"卡號": "4111111111111111803"}') == '{"卡號": "[card_number]"}'
    assert red("卡號 4111111111111111803") == "卡號 [card_number]"
    assert red("卡號 4111 1111 1111 1111") == "卡號 **** **** **** 1111"


def test_card_with_cvv_keeps_stricter_configured_action():
    cfg = parse_config("builtin:\n  card_number: drop\n", env={})
    for text in ('card_no="4111111111111111803"', "卡號 4111111111111111803"):
        assert {f.action for f in detect(text, cfg) if f.type == "card_number"} == {"drop"}, text
