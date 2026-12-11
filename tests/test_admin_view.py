import json

import pytest

from log_dlp.admin.view import ACTION_LABELS, SAMPLES, TYPE_LABELS, Change, Row, describe_changes, rules_view
from log_dlp.config import BUILTIN_DEFAULTS, default_config, parse_config
from log_dlp.detector import detect
from log_dlp.redact import redact

BS = chr(92)
NHI = ("custom:\n  - name: 健保卡號\n    pattern: '" + BS + "d{4} " + BS + "d{4} " + BS + "d{4}'\n"
       "    action: keep_ends\n    front: 2\n    back: 2\n    description: 12 位數字，每 4 位用空白隔開\n"
       "    examples: ['0000 1234 5678']\n    counter_examples: ['2026 10 23']\n")
NO_EXAMPLE = "  - {name: 病歷號, pattern: 'MR" + BS + "d{6}', action: mask}\n"
PHONE_PAUSED = "builtin:\n  phone: {action: mask_phone, paused: true}\n"


def cfg(text=""):
    return default_config(env={}) if not text else parse_config(text, env={})


def out(text, c):
    return redact(text, detect(text, c), c)[0]


def rows(view, group=None):
    return [r for r in view if group is None or r.group == group]


def by_id(c):
    view = rules_view(c)
    return {r.id: r for r in (*view["mask"], *view["not_mask"])}


def test_after_is_real_output():
    c = cfg()
    types = rows(rules_view(c)["mask"], "type")
    assert [r.id for r in types] == [f"type:{t}" for t in BUILTIN_DEFAULTS]
    for r in types:
        assert r.source == "builtin" and r.paused is False and r.label == TYPE_LABELS[r.id[5:]]
        assert r.after == out(r.before, c)
        if r.id in ("type:ubn", "type:ip"):
            assert r.after == r.before and r.action_label == ACTION_LABELS["report"]
        else:
            assert r.before != r.after


def test_samples_detected():
    c = cfg()
    for type_, sample in SAMPLES.items():
        assert type_ in {f.type for f in detect(sample, c)}, type_


def test_custom_row_uses_first_example():
    rows_ = by_id(cfg(NHI + NO_EXAMPLE))
    nhi = rows_["custom:健保卡號"]
    assert (nhi.group, nhi.source, nhi.label) == ("type", "custom", "健保卡號")
    assert nhi.before == "0000 1234 5678" and nhi.after == "00** **** **78"
    assert nhi.action == "keep_ends" and "保留前 2、後 2 碼" in nhi.action_label
    assert nhi.detail["examples"] == ["0000 1234 5678"] and nhi.detail["counter_examples"] == ["2026 10 23"]
    assert nhi.detail["front"] == 2 and nhi.detail["back"] == 2 and nhi.detail["char"] == "*"
    assert rows_["custom:病歷號"].before == "（沒有例子）"


def test_custom_field_rule_shows_field():
    text = "custom:\n  - {name: 病歷號, field: chart_no, action: mask, examples: ['X12345']}\n"
    row = by_id(cfg(text))["custom:病歷號"]
    assert row.before == "chart_no=X12345" and row.after == "chart_no=[病歷號]"
    assert row.detail["field"] == "chart_no" and row.detail["pattern"] is None


def test_paused_row():
    c = cfg(PHONE_PAUSED)
    phone = by_id(c)["type:phone"]
    assert phone.paused is True and phone.after == phone.before
    assert phone.action == "mask_phone"


def test_builtin_keep_ends_detail():
    row = by_id(cfg("builtin:\n  card_number: {action: keep_ends, front: 0, back: 4, char: '#'}\n"))["type:card_number"]
    assert row.detail == {"front": 0, "back": 4, "char": "#"} and row.after == "#### #### #### 1111"


def test_not_mask_groups():
    c = cfg()
    view = by_id(c)
    order = view["hint:訂單編號"]
    assert order.group == "hint" and order.before == order.after == "訂單編號 A123456789"
    assert order.source == "builtin" and order.detail["kind"] == "not_sensitive"
    assert view["field:rid"].group == "field" and view["field:rid"].after == view["field:rid"].before
    assert not rows(rules_view(c)["not_mask"], "value")
    values = rows(rules_view(cfg("allowlist:\n  values: ['A123456789']\n"))["not_mask"], "value")
    assert len(values) == 1 and values[0].id == "value:A123456789" and values[0].after == values[0].before


def test_sensitive_hint_rows():
    c = cfg("context:\n  sensitive: {'Member_ID': tw_id}\n  disable: [卡號]\n")
    view = by_id(c)
    own = view["shint:Member_ID"]
    assert own.group == "sensitive_hint" and own.source == "custom" and own.detail["type"] == "tw_id"
    assert own.before != own.after and own.after == out(own.before, c)
    card = view["shint:卡號"]
    assert card.paused is True and card.source == "builtin" and card.after == out(card.before, c)
    assert view["shint:身分證"].before != view["shint:身分證"].after


def test_custom_and_paused_hints_keep_spelling():
    c = cfg("context:\n  not_sensitive: ['Ship-No']\n  disable: [version]\n")
    view = by_id(c)
    assert view["hint:Ship-No"].source == "custom" and view["hint:Ship-No"].before == view["hint:Ship-No"].after
    version = view["hint:version"]
    assert version.paused is True and version.after != version.before


def test_paused_field_row():
    c = cfg("allowlist:\n  fields: [rid]\n  paused_fields: [trace_id]\n")
    view = by_id(c)
    assert view["field:trace_id"].paused is True and view["field:trace_id"].after != view["field:trace_id"].before


def test_ids_unique_and_detail_json():
    c = cfg(NHI + "context:\n  sensitive: {'Member_ID': tw_id}\n  not_sensitive: ['Ship-No']\n"
            "allowlist:\n  values: ['A123456789']\n")
    view = rules_view(c)
    all_rows = [*view["mask"], *view["not_mask"]]
    assert all(isinstance(r, Row) for r in all_rows)
    assert len({r.id for r in all_rows}) == len(all_rows)
    json.dumps([r.detail for r in all_rows], ensure_ascii=False)


def test_no_jargon():
    c = cfg(NHI + "builtin:\n  card_number: {action: keep_ends, front: 0, back: 4}\n")
    view = rules_view(c)
    for r in (*view["mask"], *view["not_mask"]):
        for text in (r.label, r.action_label or ""):
            for word in ("context", "keep_ends", "hint", "yaml"):
                assert word not in text.lower(), (r.id, text)


def test_describe_changes_orders_exposure_first():
    old, new = cfg(NHI + PHONE_PAUSED), cfg()
    changes = describe_changes(old, new)
    assert len(changes) == 2 and all(isinstance(ch, Change) for ch in changes)
    first, second = changes
    assert first.exposes is True and "健保卡號" in first.text and first.example == "0000 1234 5678"
    assert second.exposes is False and "手機" in second.text and "恢復" in second.text


def test_describe_changes_same_config_is_empty():
    assert describe_changes(cfg(NHI), cfg(NHI)) == []


@pytest.mark.parametrize("old,new,exposes,needle", [
    ("", PHONE_PAUSED, True, "手機"),
    ("", "builtin:\n  tw_id: report\n", True, "身分證"),
    ("", "builtin:\n  card_number: mask\n", False, "信用卡號"),
    ("", "builtin:\n  card_number: {action: keep_ends, front: 6, back: 4}\n", True, "信用卡號"),
    ("", "context:\n  not_sensitive: ['Ship-No']\n", True, "Ship-No"),
    ("context:\n  not_sensitive: ['Ship-No']\n", "", False, "Ship-No"),
    ("", "context:\n  disable: [訂單編號]\n", False, "訂單編號"),
    ("", "context:\n  disable: [卡號]\n", True, "卡號"),
    ("", "context:\n  sensitive: {'Member_ID': tw_id}\n", False, "Member_ID"),
    ("", "allowlist:\n  fields: [rid, trace_id, session]\n", True, "session"),
    ("", "allowlist:\n  fields: [rid]\n  paused_fields: [trace_id]\n", False, "trace_id"),
    ("", "allowlist:\n  values: ['A123456789']\n", True, "號碼"),
    ("", NHI, False, "健保卡號"),
])
def test_describe_changes_kinds(old, new, exposes, needle):
    changes = describe_changes(cfg(old), cfg(new))
    assert len(changes) == 1, changes
    ch = changes[0]
    assert ch.exposes is exposes and needle in ch.text
    if exposes:
        assert ch.example
    for word in ("context", "keep_ends", "hint", "yaml"):
        assert word not in ch.text.lower()


def test_describe_custom_pattern_change_that_stops_matching_exposes():
    narrower = NHI.replace(BS + "d{4} " + BS + "d{4} " + BS + "d{4}", "9" + BS + "d{3} " + BS + "d{4} " + BS + "d{4}")
    changes = describe_changes(cfg(NHI), cfg(narrower))
    assert len(changes) == 1 and changes[0].exposes is True and changes[0].example == "0000 1234 5678"
    assert "健保卡號" in changes[0].text


def test_view_does_not_import_ruamel_or_fastapi():
    import subprocess
    import sys
    code = ("import sys, log_dlp.admin.view; "
            "assert not any(m.split('.')[0] in ('ruamel', 'fastapi') for m in sys.modules), 'leak'")
    subprocess.run([sys.executable, "-c", code], check=True)


PHONE_REPORT = "builtin:\n  phone: report\n"
JARGON = ("pattern", "context", "window", "checksum", "regex", "hint", "yaml")


@pytest.mark.parametrize("old,new,exposes,needle,example", [
    ("", "allowlist:\n  patterns: ['A12.*']\n", True, "放行規則", None),
    ("allowlist:\n  patterns: ['A12.*']\n", "", False, "放行規則", None),
    ("", "context:\n  enabled: false\n", True, "關閉", "身分證 A123456788"),
    ("context:\n  enabled: false\n", "", True, "開啟", "訂單編號 A123456789"),
    ("", "context:\n  window: 1\n", True, "字數", "身分證 …A123456788"),
    ("context:\n  window: 1\n", "", True, "字數", "訂單編號 …A123456789"),
    ("", "detection:\n  checksum: false\n", False, "檢查碼", None),
    ("builtin:\n  ubn: mask\n", "builtin:\n  ubn: mask\ndetection:\n  checksum: false\n", True, "檢查碼", "04595257"),
    ("detection:\n  checksum: false\n", "", True, "檢查碼", "A123456788"),
    # 欄位名稱是「打錯也遮」的詞時整個值照遮，只換類型不會露出；新類型只記錄不遮時才會露出
    ("context:\n  sensitive: {'Member_ID': tw_id}\n", "context:\n  sensitive: {'Member_ID': phone}\n", False,
     "Member_ID", None),
    (PHONE_REPORT + "context:\n  sensitive: {'Member_ID': tw_id}\n",
     PHONE_REPORT + "context:\n  sensitive: {'Member_ID': phone}\n", True, "Member_ID", "Member_ID=A123456788"),
    ("context:\n  sensitive: {'Member_ID': phone}\n", "context:\n  sensitive: {'Member_ID': tw_id}\n", False,
     "Member_ID", None),
])
def test_describe_changes_other_settings(old, new, exposes, needle, example):
    changes = describe_changes(cfg(old), cfg(new))
    assert len(changes) == 1, changes
    ch = changes[0]
    assert (ch.exposes, ch.example) == (exposes, example) and needle in ch.text, ch
    for word in JARGON:
        assert word not in ch.text.lower(), ch.text
    if example:
        assert out(example, cfg(old)) != example and out(example, cfg(new)) == example


def test_values_are_not_listed_as_own_allow_patterns():
    changes = describe_changes(cfg("allowlist:\n  patterns: ['B9.*']\n"),
                               cfg("allowlist:\n  patterns: ['B9.*']\n  values: ['A123456789']\n"))
    assert len(changes) == 1 and "放行規則" not in changes[0].text


OWN_NOT = "context:\n  not_sensitive: ['批號']\n  disable: ['訂單編號']\n"
OWN_SENS = "context:\n  sensitive: {'會員證': tw_id}\n  disable: ['身分證']\n"


@pytest.mark.parametrize("old,new,example_word", [
    (OWN_NOT + "  enabled: false\n", OWN_NOT + "  enabled: true\n", "批號"),
    (OWN_SENS + "  window: 10\n", OWN_SENS + "  window: 1\n", "會員證"),
    (OWN_NOT + "  window: 1\n", OWN_NOT + "  window: 10\n", "批號"),
])
def test_detection_changes_probe_the_configs_own_words(old, new, example_word):
    changes = describe_changes(cfg(old), cfg(new))
    assert len(changes) == 1, changes
    ch = changes[0]
    assert ch.exposes is True and ch.example.startswith(example_word), ch
    assert out(ch.example, cfg(old)) != ch.example and out(ch.example, cfg(new)) == ch.example


# ---- 假名化 --------------------------------------------------------------------

PEPPER = "p" * 32
NHI_HMAC = ("custom:\n  - name: 健保卡號\n    pattern: '" + BS + "d{4} " + BS + "d{4} " + BS + "d{4}'\n"
            "    action: hmac\n    prefix: NHI_\n    examples: ['0000 1234 5678']\n")


def test_hmac_labels():
    from log_dlp.admin.view import hmac_label
    assert ACTION_LABELS["hmac"] == "假名化（換成固定代號）"
    assert hmac_label(cfg()) == "假名化（未啟用，目前以整段遮掉代替）"
    assert hmac_label(parse_config("", pepper=PEPPER)) == "假名化（換成固定代號）"


def test_hmac_rows_after_is_placeholder_with_pepper():
    # 設定畫面只顯示代號的樣子（前綴 + 12 個 *），真代號只能從「查代號」取得
    rows_ = by_id(parse_config(NHI_HMAC, pepper=PEPPER))
    tw = rows_["type:tw_id"]
    assert tw.action == "hmac" and tw.after == "ID_" + "*" * 12
    assert tw.action_label == "假名化（換成固定代號）" and tw.detail["prefix"] == "ID_"
    nhi = rows_["custom:健保卡號"]
    assert nhi.after == "NHI_" + "*" * 12
    assert nhi.detail["prefix"] == "NHI_" and nhi.action_label == "假名化（換成固定代號）"
    assert "prefix" not in rows_["type:phone"].detail


def test_hmac_rows_after_is_mask_without_pepper():
    rows_ = by_id(cfg(NHI_HMAC))
    tw, nhi = rows_["type:tw_id"], rows_["custom:健保卡號"]
    assert tw.after == "[tw_id]" and nhi.after == "[健保卡號]"
    assert tw.action_label == nhi.action_label == "假名化（未啟用，目前以整段遮掉代替）"
    assert tw.detail["prefix"] == "ID_" and nhi.detail["prefix"] == "NHI_"


def test_hmac_rule_without_prefix_shows_not_enabled():
    old = NHI_HMAC.replace("    prefix: NHI_\n", "")
    nhi = by_id(parse_config(old, pepper=PEPPER))["custom:健保卡號"]
    assert nhi.after == "[健保卡號]" and nhi.action_label == "假名化（未啟用，目前以整段遮掉代替）"
    assert nhi.detail["prefix"] is None


@pytest.mark.parametrize("old,new,exposes", [
    ("builtin:\n  card_number: hmac\n", "builtin:\n  card_number: keep_last4\n", True),
    ("builtin:\n  card_number: keep_last4\n", "builtin:\n  card_number: hmac\n", False),
    ("builtin:\n  phone: mask\n", "builtin:\n  phone: hmac\n", False),
    ("builtin:\n  phone: drop\n", "builtin:\n  phone: hmac\n", False),
])
def test_describe_changes_hmac(old, new, exposes):
    for kw in ({"env": {}}, {"pepper": PEPPER}):
        changes = describe_changes(parse_config(old, **kw), parse_config(new, **kw))
        assert len(changes) == 1 and changes[0].exposes is exposes, changes


def test_describe_custom_changes_hmac():
    keep = NHI_HMAC.replace("action: hmac\n    prefix: NHI_\n", "action: keep_last4\n")
    for kw in ({"env": {}}, {"pepper": PEPPER}):
        (ch,) = describe_changes(parse_config(NHI_HMAC, **kw), parse_config(keep, **kw))
        assert ch.exposes is True and ch.example == "0000 1234 5678"
        (ch,) = describe_changes(parse_config(keep, **kw), parse_config(NHI_HMAC, **kw))
        assert ch.exposes is False


def test_weaker_but_still_masked_change_shows_real_result():
    # 整段遮掉 → 手機格式：遮得比較少，但號碼不會原樣出現；after 是新設定實際遮出來的樣子
    (ch,) = describe_changes(cfg("builtin:\n  phone: mask\n"), cfg())
    assert ch.exposes is True and ch.example == "0912-345-678"
    assert ch.after == "09**-***-678"


def test_truly_exposing_change_after_equals_example():
    (ch,) = describe_changes(cfg(), cfg("builtin:\n  phone: report\n"))
    assert ch.exposes is True and ch.after == ch.example == "0912-345-678"
    (ch,) = describe_changes(cfg(), cfg(PHONE_PAUSED))
    assert ch.exposes is True and ch.after == ch.example


def test_custom_action_weaker_shows_real_result():
    masked = NHI.replace("action: keep_ends\n    front: 2\n    back: 2\n", "action: mask\n")
    (ch,) = describe_changes(cfg(masked), cfg(NHI))
    assert ch.exposes is True and ch.example == "0000 1234 5678"
    assert ch.after == out("0000 1234 5678", cfg(NHI)) != ch.example


def test_non_exposing_change_has_no_after():
    (ch,) = describe_changes(cfg(), cfg("builtin:\n  card_number: mask\n"))
    assert ch.exposes is False and ch.after is None


def _by_text(changes, needle):
    (ch,) = [c for c in changes if needle in c.text]
    return ch


def test_deleted_custom_rule_really_exposes():
    (ch,) = describe_changes(cfg(NHI), cfg())
    assert "不再遮：健保卡號" in ch.text
    assert ch.exposes is True and ch.after == ch.example == "0000 1234 5678"


def test_renamed_custom_rule_still_masked_is_not_exposure():
    # 改名：舊名字的規則不見了，但新名字的同一條規則照樣遮，結果沒有變少
    renamed = NHI.replace("name: 健保卡號", "name: 健保卡")
    changes = describe_changes(cfg(NHI), cfg(renamed))
    gone = _by_text(changes, "不再遮：健保卡號")
    assert gone.exposes is False and gone.example is None
    assert not any(c.exposes for c in changes)


def test_renamed_custom_rule_that_masks_less_shows_real_result():
    masked = NHI.replace("action: keep_ends\n    front: 2\n    back: 2\n", "action: mask\n")
    renamed = NHI.replace("name: 健保卡號", "name: 健保卡")
    gone = _by_text(describe_changes(cfg(masked), cfg(renamed)), "不再遮：健保卡號")
    assert gone.exposes is True and gone.example == "0000 1234 5678"
    assert gone.after == out("0000 1234 5678", cfg(renamed)) != gone.example


def test_allow_value_change_after_is_real_result():
    (ch,) = describe_changes(cfg(), cfg("allowlist:\n  values: ['A123456789']\n"))
    assert ch.exposes is True and ch.after == ch.example == "A123456789"


# ---- 欄位名稱型的提示詞（四類以外的類型只看欄位名稱）---------------------------

def test_field_hint_rows():
    c = cfg("context:\n  sensitive: {pin: password}\n")
    r = by_id(c)["shint:pin"]
    assert r.label == "欄位名稱「pin」（密碼）" and r.before == "pin=hunter2" and "hunter2" not in r.after
    assert r.detail == {"kind": "sensitive", "word": "pin", "type": "password", "mode": "field", "type_label": "密碼",
                        "words": ["pin"]}
    assert r.source == "custom" and r.paused is False and r.after == out(r.before, c)
    assert by_id(c)["shint:password"].source == "builtin"


def test_typo_hint_detail_has_mode_and_label():
    r = by_id(cfg())["shint:身分證"]
    assert r.detail == {"kind": "sensitive", "word": "身分證", "type": "tw_id", "mode": "typo", "type_label": "身分證",
                        "words": ["身分證"]}
    assert r.label == "前面寫「身分證」（身分證，打錯也遮）"


def test_builtin_keyword_aliases_merged():
    v = rules_view(cfg())
    ids = [r.id for r in v["mask"] if r.group == "sensitive_hint"]
    assert "shint:api_key" in ids and "shint:apikey" not in ids
    r = by_id(cfg())["shint:api_key"]
    assert "apikey" in r.label and r.label == "欄位名稱「api_key、apikey」（金鑰）"
    assert r.detail["words"] == ["api_key", "apikey"]
    assert r.detail["word"] == "api_key" and r.before == "api_key=sk_test_abcdefghijklmnop1234"


def test_field_hint_samples_per_type():
    c = cfg(NHI + "context:\n  sensitive: {mail: email, tok: jwt, host: ip, tax: ubn, sec: cvv, nhi: 健保卡號}\n")
    view = by_id(c)
    assert view["shint:mail"].before == "mail=amy@example.com"
    assert view["shint:tok"].before == f"tok={SAMPLES['jwt']}"
    assert view["shint:host"].before == "host=10.0.0.1" and view["shint:tax"].before == "tax=04595257"
    assert view["shint:sec"].before == "sec=123"
    nhi = view["shint:nhi"]
    assert nhi.before == "nhi=0000 1234 5678" and nhi.detail["type_label"] == "健保卡號"
    assert nhi.label == "欄位名稱「nhi」（健保卡號）"


def test_field_hint_custom_type_without_example():
    c = cfg("custom:\n" + NO_EXAMPLE + "context:\n  sensitive: {mr: 病歷號}\n")
    assert by_id(c)["shint:mr"].before == "mr=ABC123"


def test_paused_builtin_keyword_still_listed():
    c = cfg("context:\n  disable: [api_key, password]\n")
    view = by_id(c)
    assert view["shint:api_key"].paused is True and view["shint:password"].paused is True
    assert view["shint:passwd"].paused is False


def test_sensitive_hint_rows_sorted_by_type_order():
    c = cfg(NHI + "context:\n  sensitive: {nhi: 健保卡號, mail: email, pin: password}\n")
    hints = rows(rules_view(c)["mask"], "sensitive_hint")
    order = [r.id.split(":", 1)[1] for r in rows(rules_view(c)["mask"], "type")]
    ranks = [order.index(r.detail["type"]) for r in hints]
    assert ranks == sorted(ranks)


def test_field_hint_change_text():
    old, new = cfg(), cfg("context:\n  sensitive: {pin: password}\n")
    texts = [c.text for c in describe_changes(old, new)]
    assert "新增要遮：欄位名稱「pin」當成密碼" in texts, texts


def test_pause_builtin_keyword_change_text():
    changes = describe_changes(cfg(), cfg("context:\n  disable: [api_key]\n"))
    assert [c.text for c in changes] == ["暫停要遮：欄位名稱「api_key」當成金鑰"], changes


def test_field_hint_type_change_text():
    changes = describe_changes(cfg("context:\n  sensitive: {pin: password}\n"),
                               cfg("context:\n  sensitive: {pin: cvv}\n"))
    assert len(changes) == 1 and "pin" in changes[0].text and "CVV" in changes[0].text, changes
