from pathlib import Path

import pytest

from log_dlp.admin.edits import EditError, apply_edit
from log_dlp.config import ConfigError, KeepEnds, parse_config
from log_dlp.detector.context import normalize_key

# 整個檔案都拿 sec-scanner 的真實設定檔當素材；匯出成獨立的 log-dlp repo 後沒有這個檔，整個模組略過
REAL_PATH = Path(__file__).resolve().parents[2] / "config" / "dlp.yaml"
if not REAL_PATH.exists():
    pytest.skip("只在 sec-scanner 裡跑：需要 config/dlp.yaml", allow_module_level=True)
REAL = REAL_PATH.read_text(encoding="utf-8")
BS = chr(92)
NHI = {"op": "add_custom", "name": "健保卡號", "pattern": BS + "d{4} " + BS + "d{4} " + BS + "d{4}",
       "action": "keep_ends", "front": 2, "back": 2, "description": "12 位數字，每 4 位用空白隔開",
       "examples": ["0000 1234 5678"], "counter_examples": ["2026 10 23"]}


def run(text, *ops):
    summary = None
    for op in ops:
        text, summary = apply_edit(text, op)
    return text, summary


def cfg_of(text):
    return parse_config(text, env={})


def test_comments_and_untouched_lines_preserved():
    new, _ = apply_edit(REAL, {"op": "pause_builtin", "type": "phone"})
    old_lines, new_lines = REAL.splitlines(), new.splitlines()
    assert len(old_lines) == len(new_lines)
    changed = [i for i, (a, b) in enumerate(zip(old_lines, new_lines)) if a != b]
    assert len(changed) == 1 and new_lines[changed[0]].lstrip().startswith("phone:")
    for line in old_lines:
        if "#" in line:
            comment = line[line.index("#"):]
            assert comment in new
    assert cfg_of(new).builtin_paused == {"phone": "mask_phone"}


@pytest.mark.parametrize("name", ["tw_id", "arc_id", "phone", "email", "card_number", "cvv", "password"])
def test_pause_then_resume_restores_text_exactly(name):
    paused, _ = apply_edit(REAL, {"op": "pause_builtin", "type": name})
    back, _ = apply_edit(paused, {"op": "resume_builtin", "type": name})
    assert back == REAL


def test_set_builtin_back_and_forth_restores_text_exactly():
    changed, _ = apply_edit(REAL, {"op": "set_builtin", "type": "phone", "action": "mask"})
    back, _ = apply_edit(changed, {"op": "set_builtin", "type": "phone", "action": "mask_phone"})
    assert back == REAL


def test_changed_line_aligns_with_neighbours():
    text = "builtin:\n  tw_id:       hmac           # 身分證\n  phone:       mask_phone     # 手機\n  email:       mask_email     # Email\n"
    new, _ = apply_edit(text, {"op": "set_builtin", "type": "phone", "action": "mask"})
    assert new.splitlines()[2] == "  phone:       mask           # 手機"


def test_changed_line_too_long_keeps_one_space_before_comment():
    text = "builtin:\n  tw_id:       hmac           # 身分證\n  phone:       mask_phone     # 手機\n  email:       mask_email     # Email\n"
    new, _ = apply_edit(text, {"op": "pause_builtin", "type": "phone"})
    assert new.splitlines()[2] == "  phone:       {action: mask_phone, paused: true} # 手機"
    assert cfg_of(new).builtin_paused == {"phone": "mask_phone"}


def test_unaligned_block_keeps_ruamel_layout():
    text = "context:\n  sensitive: {}   # 是個資\n  disable: []   # 關掉\n  not_sensitive: []\n"
    new, _ = apply_edit(text, {"op": "pause_hint", "word": "version"})
    assert "  disable: [version]" in new.splitlines()[2]


def test_yaml_11_off_stays_off():
    text = "builtin:\n  ip: off       # 關閉\n  phone: mask_phone\n"
    new, _ = apply_edit(text, {"op": "set_builtin", "type": "phone", "action": "mask"})
    assert "  ip: off       # 關閉" in new.splitlines()
    cfg = cfg_of(new)
    assert cfg.builtin["ip"] == "off" and cfg.builtin["phone"] == "mask"


def test_new_strings_that_yaml_11_reads_as_bool_are_quoted():
    new, _ = run(REAL, {"op": "add_hint", "kind": "not_sensitive", "word": "yes"},
                 {"op": "add_allow_field", "field": "on"}, {"op": "add_allow_value", "value": "0912"})
    cfg = cfg_of(new)
    assert "yes" in cfg.context.not_sensitive
    assert "on" in cfg.allow_fields and cfg.allow_values == ("0912",)


def test_flow_list_append():
    text = "allowlist:\n  fields: [rid, trace_id]     # 這些欄位的值一律不處理\n"
    new, _ = apply_edit(text, {"op": "add_allow_field", "field": "user_ref"})
    assert cfg_of(new).allow_fields == {"rid", "trace_id", "user_ref"}
    assert "# 這些欄位的值一律不處理" in new
    assert "[rid, trace_id, 'user_ref']" in new


def test_empty_flow_list_stays_one_line_and_comments_stay_in_place():
    new, _ = apply_edit(REAL, {"op": "pause_hint", "word": "version"})
    lines = new.splitlines()
    i = lines.index("# 自訂規則：公司專屬的敏感編號")
    assert lines[i - 2].startswith("  disable: [version]") and lines[i + 1].startswith("custom:")
    assert len(lines) == len(REAL.splitlines())


def test_custom_added_into_empty_list_keeps_commented_examples():
    new, _ = apply_edit(REAL, NHI)
    assert "  #   pattern: 'EX" + BS + "d{8}'" in new
    assert new.count("#") == REAL.count("#")
    (rule,) = cfg_of(new).custom
    assert rule.name == "健保卡號" and rule.pattern.pattern == NHI["pattern"]


def test_deleting_custom_keeps_following_comments():
    new, _ = run(REAL, NHI, {"op": "delete_custom", "name": "健保卡號"})
    assert new.splitlines() == ["custom: []" if line.startswith("custom:") else line for line in REAL.splitlines()]


def test_new_builtin_key_goes_in_type_order_and_keeps_blank_lines():
    new, _ = apply_edit(REAL, {"op": "pause_builtin", "type": "ip"})
    lines = new.splitlines()
    i = lines.index("  ip:          {action: report, paused: true}")  # 新加的一行也照上下對齊
    assert lines[i - 1].startswith("  jwt:") and lines[i + 1].startswith("  ubn:")
    assert lines[lines.index("detection:") - 1] == ""


def test_untouched_lines_kept_for_crlf_files():
    text = REAL.replace("\n", "\r\n")
    new, _ = apply_edit(text, {"op": "pause_builtin", "type": "phone"})
    assert "\r\n" in new and "\n" not in new.replace("\r\n", "")
    assert sum(a != b for a, b in zip(text.splitlines(), new.splitlines())) == 1


def test_empty_file_gets_sections_created():
    new, summary = apply_edit("", {"op": "add_hint", "kind": "sensitive", "word": "病患身分證", "type": "tw_id"})
    assert cfg_of(new).context.sensitive[normalize_key("病患身分證")] == "tw_id"
    assert summary == "新增要遮：前面寫「病患身分證」（打錯也遮）"


PAUSED_PHONE = "builtin:\n  phone: {action: mask_phone, paused: true}\n"
WITH_NHI = run(REAL, NHI)[0]
WITH_HINTS = run(REAL, {"op": "add_hint", "kind": "not_sensitive", "word": "掛號序號"},
                 {"op": "add_hint", "kind": "sensitive", "word": "病患身分證", "type": "tw_id"})[0]
WITH_FIELD = run(REAL, {"op": "add_allow_field", "field": "user_ref"})[0]
WITH_VALUE = run(REAL, {"op": "add_allow_value", "value": "A123456789"})[0]
PAUSED_HINT = run(REAL, {"op": "pause_hint", "word": "訂單編號"})[0]
PAUSED_FIELD = run(REAL, {"op": "pause_allow_field", "field": "trace_id"})[0]


def _nhi(cfg):
    (rule,) = cfg.custom
    return (rule.name, rule.action, rule.description, rule.examples, rule.counter_examples,
            cfg.keep_ends[rule.name]) == ("健保卡號", "keep_ends", NHI["description"], ("0000 1234 5678",),
                                          ("2026 10 23",), KeepEnds(2, 2))


ROUNDTRIP = [
    (REAL, {"op": "set_builtin", "type": "card_number", "action": "mask"},
     lambda c: c.builtin["card_number"] == "mask", "信用卡號改成整段遮掉"),
    (REAL, {"op": "set_builtin", "type": "phone", "action": "keep_ends", "front": 2, "back": 3},
     lambda c: c.builtin["phone"] == "keep_ends" and c.keep_ends["phone"] == KeepEnds(2, 3),
     "手機改成自訂（保留前 2、後 3 碼）"),
    (REAL, {"op": "set_builtin", "type": "ip", "action": "mask"},
     lambda c: c.builtin["ip"] == "mask", "IP改成整段遮掉"),
    (REAL, {"op": "pause_builtin", "type": "phone"},
     lambda c: c.builtin["phone"] == "off" and c.builtin_paused == {"phone": "mask_phone"}, "暫停：手機"),
    (REAL, {"op": "pause_builtin", "type": "ip"},
     lambda c: c.builtin["ip"] == "off" and c.builtin_paused == {"ip": "report"}, "暫停：IP"),
    (PAUSED_PHONE, {"op": "resume_builtin", "type": "phone"},
     lambda c: c.builtin["phone"] == "mask_phone" and not c.builtin_paused, "恢復：手機"),
    (REAL, NHI, _nhi, "新增要遮：健保卡號（保留前 2、後 2 碼）"),
    (WITH_NHI, {"op": "update_custom", "old_name": "健保卡號", "name": "健保卡號", "pattern": BS + "d{12}",
                "action": "mask"},
     lambda c: [(r.name, r.action, r.pattern.pattern, r.examples) for r in c.custom]
     == [("健保卡號", "mask", BS + "d{12}", ())] and not c.keep_ends, "修改要遮：健保卡號"),
    (WITH_NHI, {**NHI, "op": "update_custom", "old_name": "健保卡號", "name": "健保卡"},
     lambda c: [r.name for r in c.custom] == ["健保卡"], "修改要遮：健保卡"),
    (WITH_NHI, {"op": "delete_custom", "name": "健保卡號"}, lambda c: c.custom == (), "刪除：健保卡號"),
    (REAL, {"op": "add_hint", "kind": "not_sensitive", "word": "掛號序號"},
     lambda c: normalize_key("掛號序號") in c.context.not_sensitive, "新增不要遮：前面寫「掛號序號」"),
    (REAL, {"op": "add_hint", "kind": "sensitive", "word": "病患身分證", "type": "tw_id"},
     lambda c: c.context.sensitive[normalize_key("病患身分證")] == "tw_id",
     "新增要遮：前面寫「病患身分證」（打錯也遮）"),
    (WITH_HINTS, {"op": "delete_hint", "kind": "not_sensitive", "word": "掛號序號"},
     lambda c: normalize_key("掛號序號") not in c.context.not_sensitive, "刪除：前面寫「掛號序號」"),
    (WITH_HINTS, {"op": "delete_hint", "kind": "sensitive", "word": "病患身分證"},
     lambda c: normalize_key("病患身分證") not in c.context.sensitive, "刪除：前面寫「病患身分證」"),
    (REAL, {"op": "pause_hint", "word": "訂單編號"},
     lambda c: normalize_key("訂單編號") not in c.context.not_sensitive, "暫停：前面寫「訂單編號」"),
    (REAL, {"op": "pause_hint", "word": "身分證"},
     lambda c: normalize_key("身分證") not in c.context.sensitive, "暫停：前面寫「身分證」"),
    (PAUSED_HINT, {"op": "resume_hint", "word": "訂單編號"},
     lambda c: normalize_key("訂單編號") in c.context.not_sensitive, "恢復：前面寫「訂單編號」"),
    (REAL, {"op": "add_allow_field", "field": "user_ref"},
     lambda c: c.allow_fields == {"rid", "trace_id", "user_ref"}, "新增不要遮：整個欄位 user_ref 不檢查"),
    (WITH_FIELD, {"op": "delete_allow_field", "field": "user_ref"},
     lambda c: c.allow_fields == {"rid", "trace_id"}, "刪除：整個欄位 user_ref 不檢查"),
    (REAL, {"op": "pause_allow_field", "field": "trace_id"},
     lambda c: c.allow_fields == {"rid"} and c.allow_paused_fields == ("trace_id",), "暫停：整個欄位 trace_id 不檢查"),
    (PAUSED_FIELD, {"op": "resume_allow_field", "field": "trace_id"},
     lambda c: c.allow_fields == {"rid", "trace_id"} and c.allow_paused_fields == (), "恢復：整個欄位 trace_id 不檢查"),
    ("", {"op": "pause_allow_field", "field": "rid"},
     lambda c: c.allow_fields == {"trace_id"} and c.allow_paused_fields == ("rid",), "暫停：整個欄位 rid 不檢查"),
    (REAL, {"op": "add_allow_value", "value": "A123456789"},
     lambda c: c.allow_values == ("A123456789",), "新增不要遮：1 個指定號碼"),
    (WITH_VALUE, {"op": "delete_allow_value", "value": "A123456789"},
     lambda c: c.allow_values == (), "刪除：1 個指定號碼"),
]


@pytest.mark.parametrize("text,op,check,summary", ROUNDTRIP, ids=[f"{i}-{r[1]['op']}" for i, r in enumerate(ROUNDTRIP)])
def test_each_op_roundtrip(text, op, check, summary):
    new, got = apply_edit(text, op)
    assert check(cfg_of(new))
    assert got == summary


def test_pause_resume_restores_action():
    text = "builtin:\n  card_number: keep_last4   # 留後四碼\n  phone: {action: keep_ends, front: 0, back: 4}\n"
    paused, _ = run(text, {"op": "pause_builtin", "type": "card_number"}, {"op": "pause_builtin", "type": "phone"})
    cfg = cfg_of(paused)
    assert cfg.builtin["card_number"] == cfg.builtin["phone"] == "off"
    back, _ = run(paused, {"op": "resume_builtin", "type": "card_number"}, {"op": "resume_builtin", "type": "phone"})
    line = back.splitlines()[1]
    assert line.startswith("  card_number: keep_last4 ") and line.endswith(" # 留後四碼")
    cfg = cfg_of(back)
    assert cfg.builtin["card_number"] == "keep_last4" and cfg.builtin["phone"] == "keep_ends"
    assert cfg.keep_ends["phone"] == KeepEnds(0, 4) and not cfg.builtin_paused


def test_pause_builtin_with_paused_false_written():
    new, _ = apply_edit("builtin:\n  phone: {action: mask, paused: false}\n", {"op": "pause_builtin", "type": "phone"})
    assert "phone: {action: mask, paused: true}" in new
    assert cfg_of(new).builtin_paused == {"phone": "mask"}


def test_set_builtin_keeps_pause_state():
    new, _ = apply_edit(PAUSED_PHONE, {"op": "set_builtin", "type": "phone", "action": "mask"})
    cfg = cfg_of(new)
    assert cfg.builtin["phone"] == "off" and cfg.builtin_paused == {"phone": "mask"}


def test_builtin_cannot_be_deleted_or_renamed():
    with pytest.raises(EditError):
        apply_edit(REAL, {"op": "delete_custom", "name": "phone"})
    with pytest.raises(EditError):
        apply_edit(WITH_NHI, {**NHI, "op": "update_custom", "old_name": "健保卡號", "name": "phone"})
    with pytest.raises(EditError):
        apply_edit(REAL, {**NHI, "name": "tw_id"})


def test_builtin_hints_and_fields_cannot_be_deleted():
    for op in ({"op": "delete_hint", "kind": "not_sensitive", "word": "訂單編號"},
               {"op": "delete_hint", "kind": "sensitive", "word": "身分證"},
               {"op": "delete_allow_field", "field": "rid"},
               {"op": "delete_allow_field", "field": "TRACE_ID"}):
        with pytest.raises(EditError):
            apply_edit(REAL, op)


def test_allow_value_summary_has_no_value():
    _, summary = apply_edit(REAL, {"op": "add_allow_value", "value": "A123456789"})
    assert "A123456789" not in summary
    with pytest.raises(EditError) as e:
        apply_edit(WITH_VALUE, {"op": "add_allow_value", "value": "A123456789"})
    assert "A123456789" not in str(e.value)


INVALID = [
    "not a mapping",
    {"op": "explode"},
    {"type": "phone"},
    {"op": "set_builtin", "type": "phone"},
    {"op": "set_builtin", "type": "nhi", "action": "mask"},
    {"op": "set_builtin", "type": "phone", "action": "blur"},
    {"op": "set_builtin", "type": "phone", "action": "off"},
    {"op": "set_builtin", "type": "phone", "action": "keep_ends", "front": 51, "back": 0},
    {"op": "set_builtin", "type": "phone", "action": "keep_ends", "front": -1, "back": 0},
    {"op": "set_builtin", "type": "phone", "action": "keep_ends", "front": True, "back": 0},
    {"op": "set_builtin", "type": "phone", "action": "keep_ends", "front": 2},
    {"op": "set_builtin", "type": "phone", "action": "keep_ends", "front": 2, "back": 2, "char": "**"},
    {"op": "pause_builtin", "type": "nhi"},
    {"op": "resume_builtin", "type": "phone"},
    {**NHI, "action": "blur"},
    {**NHI, "action": "off"},
    {**NHI, "front": 99},
    {**NHI, "pattern": "("},
    {**NHI, "pattern": ""},
    {**NHI, "name": ""},
    {**NHI, "examples": "0000 1234 5678"},
    {k: v for k, v in NHI.items() if k != "pattern"},
    {"op": "update_custom", "old_name": "不存在", "name": "x", "pattern": "x", "action": "mask"},
    {"op": "delete_custom", "name": "不存在"},
    {"op": "add_hint", "kind": "sensitive", "word": "病患身分證"},
    {"op": "add_hint", "kind": "sensitive", "word": "病患身分證", "type": "不存在"},
    {"op": "add_hint", "kind": "maybe", "word": "掛號序號"},
    {"op": "add_hint", "kind": "not_sensitive", "word": "  "},
    {"op": "add_hint", "kind": "not_sensitive", "word": "訂單編號"},
    {"op": "add_hint", "kind": "not_sensitive", "word": "身分證"},
    {"op": "delete_hint", "kind": "not_sensitive", "word": "沒有這個詞"},
    {"op": "pause_hint", "word": "掛號序號"},
    {"op": "resume_hint", "word": "訂單編號"},
    {"op": "add_allow_field", "field": "rid"},
    {"op": "add_allow_field", "field": ""},
    {"op": "delete_allow_field", "field": "user_ref"},
    {"op": "pause_allow_field", "field": "user_ref"},
    {"op": "resume_allow_field", "field": "rid"},
    {"op": "delete_allow_value", "value": "A123456789"},
    {"op": "add_allow_value", "value": ""},
]


@pytest.mark.parametrize("op", INVALID, ids=range(len(INVALID)))
def test_invalid_ops(op):
    with pytest.raises(EditError) as e:
        apply_edit(REAL, op)
    assert e.value.args[0] and "YAML" not in str(e.value)


def test_duplicate_custom_names_rejected():
    with pytest.raises(EditError):
        apply_edit(WITH_NHI, NHI)
    two = apply_edit(WITH_NHI, {**NHI, "name": "健保卡"})[0]
    with pytest.raises(EditError):
        apply_edit(two, {**NHI, "op": "update_custom", "old_name": "健保卡", "name": "健保卡號"})


def test_already_paused_or_resumed_is_an_error():
    for text, op in ((PAUSED_PHONE, {"op": "pause_builtin", "type": "phone"}),
                     (PAUSED_HINT, {"op": "pause_hint", "word": "訂單編號"}),
                     (PAUSED_FIELD, {"op": "pause_allow_field", "field": "trace_id"}),
                     (PAUSED_FIELD, {"op": "add_allow_field", "field": "trace_id"})):
        with pytest.raises(EditError):
            apply_edit(text, op)


def test_result_that_does_not_parse_raises_config_error():
    broken = "builtin:\n  phone: mask_phone\nallowlist:\n  patterns: ['(']\n"
    with pytest.raises(ConfigError):
        apply_edit(broken, {"op": "pause_builtin", "type": "phone"})


def test_invalid_yaml_input_raises_config_error():
    with pytest.raises(ConfigError):
        apply_edit("builtin: [\n", {"op": "pause_builtin", "type": "phone"})


def test_base_modules_do_not_load_ruamel():
    import subprocess
    import sys
    code = ("import sys, log_dlp, log_dlp.config, log_dlp.detector, log_dlp.redact, log_dlp.pipeline; "
            "print(sorted(m for m in sys.modules if m.split('.')[0] == 'ruamel' or m.startswith('log_dlp.admin')))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert out.strip() == "[]"


INJECTION = ["?x", "? e", "a?b", "a: b", "#c", "- d", "'q\"", "a\nb", "a\tb", "?卡號", "?身分證", "on", "[x]",
             "{y}", "*a", "&b", "!t", "%p", "@q", "`r", "|s", ">t", ",u", "a, b", "x #y", "a" + BS + "b"]
# (op 產生器, 從 pyyaml 讀出的資料取回寫入值)
WRITERS = {
    "not_sensitive": (lambda s: {"op": "add_hint", "kind": "not_sensitive", "word": s},
                      lambda d: d["context"]["not_sensitive"][-1]),
    "sensitive": (lambda s: {"op": "add_hint", "kind": "sensitive", "word": s, "type": "phone"},
                  lambda d: [k for k in d["context"]["sensitive"]][-1]),
    "field": (lambda s: {"op": "add_allow_field", "field": s}, lambda d: d["allowlist"]["fields"][-1]),
    "value": (lambda s: {"op": "add_allow_value", "value": s}, lambda d: d["allowlist"]["values"][-1]),
    "custom_name": (lambda s: {**NHI, "name": s}, lambda d: d["custom"][-1]["name"]),
    "custom_field": (lambda s: {"op": "add_custom", "name": "會員編號", "field": s, "action": "mask"},
                     lambda d: d["custom"][-1]["field"]),
    "description": (lambda s: {**NHI, "description": s}, lambda d: d["custom"][-1]["description"]),
    "examples": (lambda s: {**NHI, "examples": [s]}, lambda d: d["custom"][-1]["examples"][0]),
    "counter_examples": (lambda s: {**NHI, "counter_examples": [s]}, lambda d: d["custom"][-1]["counter_examples"][0]),
}
BASE_CTX = cfg_of(REAL).context


@pytest.mark.parametrize("writer", list(WRITERS))
@pytest.mark.parametrize("s", INJECTION, ids=range(len(INJECTION)))
def test_user_strings_are_written_literally(writer, s):
    import yaml
    make_op, read_back = WRITERS[writer]
    new, _ = apply_edit(REAL, make_op(s))
    assert read_back(yaml.safe_load(new)) == s.strip()
    ctx = cfg_of(new).context
    assert all(ctx.sensitive.get(k) == v for k, v in BASE_CTX.sensitive.items())
    assert BASE_CTX.not_sensitive <= ctx.not_sensitive


@pytest.mark.parametrize("char", ["?", "#", "-", "'", '"', ":", ",", "[", "{", "&", "!", "|", "%", "@", "`"])
def test_keep_ends_char_written_literally(char):
    new, _ = apply_edit(REAL, {"op": "set_builtin", "type": "phone", "action": "keep_ends", "front": 2, "back": 3,
                               "char": char})
    assert cfg_of(new).keep_ends["phone"] == KeepEnds(2, 3, char)


def _hand_written_item(s):
    """手寫的清單項目：pyyaml 讀得回原字串就不加引號（模擬人工寫法），否則用雙引號。"""
    import json
    import yaml
    try:
        if yaml.safe_load("- " + s) == [s]:
            return s
    except yaml.YAMLError:
        pass
    return json.dumps(s, ensure_ascii=False)


@pytest.mark.parametrize("move", ["pause", "resume"])
@pytest.mark.parametrize("s", INJECTION, ids=range(len(INJECTION)))
def test_moved_fields_stay_literal(move, s):
    import yaml
    s = s.strip()
    src, dst = ("fields", "paused_fields") if move == "pause" else ("paused_fields", "fields")
    text = f"allowlist:\n  {src}:\n    - rid\n    - {_hand_written_item(s)}\n"
    if move == "resume":
        text = "allowlist:\n  fields: [trace_id]\n" + text.split("\n", 1)[1]
    new, _ = apply_edit(text, {"op": f"{move}_allow_field", "field": s})
    assert yaml.safe_load(new)["allowlist"][dst][-1] == s
    cfg_of(new)


@pytest.mark.parametrize("s", INJECTION, ids=range(len(INJECTION)))
def test_pattern_written_literally(s):
    import re
    import yaml
    try:
        re.compile(s.strip())
    except re.error:
        pytest.skip("不是有效的正規表示式")
    new, _ = apply_edit(REAL, {**NHI, "pattern": s})
    assert yaml.safe_load(new)["custom"][-1]["pattern"] == s
    assert cfg_of(new).custom[-1].pattern.pattern == s


# ---- 假名化：選項、前綴、改名提示 ---------------------------------------------

PEPPER = "p" * 32
NHI_HMAC = {"op": "add_custom", "name": "健保卡號", "pattern": BS + "d{4} " + BS + "d{4} " + BS + "d{4}",
            "action": "hmac", "prefix": "NHI_", "examples": ["0000 1234 5678"]}
WITH_NHI_HMAC = run(REAL, NHI_HMAC)[0]


def test_set_builtin_hmac_roundtrip():
    new, summary = apply_edit(REAL, {"op": "set_builtin", "type": "phone", "action": "hmac"})
    assert cfg_of(new).builtin["phone"] == "hmac"
    assert summary == "手機改成假名化"


@pytest.mark.parametrize("secret", ["password", "cvv", "api_key", "jwt"])
def test_set_builtin_secret_cannot_be_pseudonymized(secret):
    # 相同的密碼會換成相同的代號，看得出哪些帳號共用密碼
    with pytest.raises(EditError) as e:
        apply_edit(REAL, {"op": "set_builtin", "type": secret, "action": "hmac"})
    assert str(e.value) == "這一類是祕密，不能換成代號"


def test_secret_already_hmac_in_config_still_loads():
    assert cfg_of("builtin:\n  password: hmac\n").builtin["password"] == "hmac"


def test_set_builtin_rejects_prefix():
    with pytest.raises(EditError) as e:
        apply_edit(REAL, {"op": "set_builtin", "type": "phone", "action": "hmac", "prefix": "TEL_"})
    assert "前綴" in str(e.value)


def test_add_custom_hmac_roundtrip_and_code():
    new, summary = apply_edit(REAL, NHI_HMAC)
    assert summary == "新增要遮：健保卡號（假名化，前綴 NHI_）"
    (rule,) = cfg_of(new).custom
    assert (rule.name, rule.action, rule.prefix) == ("健保卡號", "hmac", "NHI_")
    cfg = parse_config(new, pepper=PEPPER)
    assert cfg.hmac_prefix["健保卡號"] == "NHI_"
    from log_dlp.detector import detect
    from log_dlp.pseudonym import pseudonym
    from log_dlp.redact import redact
    line = "nhi 0000 1234 5678"
    assert redact(line, detect(line, cfg), cfg)[0] == "nhi " + pseudonym(PEPPER, "健保卡號", "0000 1234 5678", "NHI_")


def test_update_custom_hmac_keeps_prefix_and_rename_warns():
    new, summary = apply_edit(WITH_NHI_HMAC, {**NHI_HMAC, "op": "update_custom", "old_name": "健保卡號",
                                              "prefix": "HC_"})
    assert [(r.name, r.prefix) for r in cfg_of(new).custom] == [("健保卡號", "HC_")]
    assert summary == "修改要遮：健保卡號（改名或改前綴後代號會不同）"
    new, summary = apply_edit(WITH_NHI_HMAC, {**NHI_HMAC, "op": "update_custom", "old_name": "健保卡號",
                                              "name": "健保卡"})
    assert [(r.name, r.prefix) for r in cfg_of(new).custom] == [("健保卡", "NHI_")]
    assert summary == "修改要遮：健保卡（改名或改前綴後代號會不同）"
    _, summary = apply_edit(WITH_NHI_HMAC, {**NHI_HMAC, "op": "update_custom", "old_name": "健保卡號",
                                            "examples": ["1111 2222 3333"]})
    assert summary == "修改要遮：健保卡號"


def test_rename_of_non_hmac_rule_has_no_warning():
    _, summary = apply_edit(WITH_NHI, {**NHI, "op": "update_custom", "old_name": "健保卡號", "name": "健保卡"})
    assert "代號" not in summary


def test_update_custom_away_from_hmac_drops_prefix():
    new, _ = apply_edit(WITH_NHI_HMAC, {**NHI_HMAC, "op": "update_custom", "old_name": "健保卡號",
                                        "action": "mask", "prefix": None})
    (rule,) = cfg_of(new).custom
    assert (rule.action, rule.prefix) == ("mask", None)
    assert "prefix" not in new


def test_hmac_prefix_written_literally():
    new, _ = apply_edit(REAL, NHI_HMAC)
    assert "prefix: 'NHI_'" in new


PREFIX_FORMAT = "前綴只能用大寫英文、數字和底線，而且要以底線結尾"


@pytest.mark.parametrize("prefix,message", [
    (None, "選了假名化，要填前綴（例如 NHI_）"),
    ("", "選了假名化，要填前綴（例如 NHI_）"),
    ("nhi_", PREFIX_FORMAT),
    ("NHI", PREFIX_FORMAT),
    ("NHI-", PREFIX_FORMAT),
    ("健保_", PREFIX_FORMAT),
    (123, PREFIX_FORMAT),
    ("_", "前綴要 2 到 12 個字"),
    ("ABCDEFGHIJKL_", "前綴要 2 到 12 個字"),
    ("ID_", "這個前綴已經有其他號碼在用，請換一個"),
    ("EMAIL_", "這個前綴已經有其他號碼在用，請換一個"),
])
def test_bad_prefix_is_plain_edit_error(prefix, message):
    op = {k: v for k, v in NHI_HMAC.items() if k != "prefix"}
    if prefix is not None:
        op["prefix"] = prefix
    with pytest.raises(EditError) as e:
        apply_edit(REAL, op)
    assert str(e.value) == message


def test_prefix_used_by_other_custom_rule_rejected():
    other = {**NHI_HMAC, "name": "病歷號", "pattern": "MR" + BS + "d{6}", "examples": ["MR123456"]}
    with pytest.raises(EditError) as e:
        apply_edit(WITH_NHI_HMAC, other)
    assert str(e.value) == "這個前綴已經有其他號碼在用，請換一個"
    two = apply_edit(WITH_NHI_HMAC, {**other, "prefix": "MR_"})[0]
    with pytest.raises(EditError):
        apply_edit(two, {**other, "op": "update_custom", "old_name": "病歷號", "prefix": "NHI_"})
    # 自己原本的前綴不算重複
    apply_edit(two, {**other, "op": "update_custom", "old_name": "病歷號", "prefix": "MR_"})


def test_hmac_rule_name_with_colon_rejected():
    with pytest.raises(EditError) as e:
        apply_edit(REAL, {**NHI_HMAC, "name": "健保:卡號"})
    assert "冒號" in str(e.value)
    apply_edit(REAL, {**NHI, "name": "健保:卡號"})  # 不是假名化就可以


# ---- 提示詞可指向任何類型；自訂類型刪除、改名時連動 ---------------------------

def test_add_hint_any_type():
    text, s = run(REAL, {"op": "add_hint", "kind": "sensitive", "word": "pin", "type": "password"})
    assert cfg_of(text).context.field_words["pin"] == "password"


def test_add_hint_custom_type_and_unknown():
    text, _ = run(REAL, NHI, {"op": "add_hint", "kind": "sensitive", "word": "nhi", "type": "健保卡號"})
    assert cfg_of(text).context.field_words["nhi"] == "健保卡號"
    with pytest.raises(EditError, match="請選擇對應的號碼類型"):
        run(REAL, {"op": "add_hint", "kind": "sensitive", "word": "x", "type": "不存在"})


@pytest.mark.parametrize("word", ["password", "API-KEY", "idno"])
def test_add_hint_rejects_existing_word(word):
    with pytest.raises(EditError, match="這個詞已經有了"):
        run(REAL, {"op": "add_hint", "kind": "sensitive", "word": word, "type": "email"})


def test_pause_builtin_keyword():
    text, _ = run(REAL, {"op": "pause_hint", "word": "password"})
    assert cfg_of(text).context.keyword_off == frozenset({"password"})


def test_delete_custom_cascades_words():
    text, _ = run(REAL, NHI, {"op": "add_hint", "kind": "sensitive", "word": "nhi", "type": "健保卡號"})
    text, s = run(text, {"op": "delete_custom", "name": "健保卡號"})
    assert "nhi" not in cfg_of(text).context.field_words and s == "刪除：健保卡號（連同 1 個詞）"


def test_rename_custom_moves_words():
    text, _ = run(REAL, NHI, {"op": "add_hint", "kind": "sensitive", "word": "nhi", "type": "健保卡號"})
    text, _ = run(text, {**NHI, "op": "update_custom", "old_name": "健保卡號", "name": "健保卡"})
    assert cfg_of(text).context.field_words["nhi"] == "健保卡"


def test_builtin_keyword_cannot_be_deleted_only_paused():
    with pytest.raises(EditError, match="內建的詞不能刪除"):
        run(REAL, {"op": "delete_hint", "kind": "sensitive", "word": "token"})


def test_delete_custom_keeps_words_while_same_name_rule_remains():
    # v0.4.0 的舊設定檔可能有同名規則：還有同名規則留下時，詞不能跟著刪
    text, _ = run(REAL, NHI, {"op": "add_hint", "kind": "sensitive", "word": "nhi", "type": "健保卡號"})
    lines = text.splitlines()
    i = next(n for n, line in enumerate(lines) if line.startswith("custom:"))
    dup = ["  - name: '健保卡號'", "    pattern: 'NH" + BS + "d{6}'", "    action: mask"]
    text = "\n".join(lines[:i + 1] + dup + lines[i + 1:]) + "\n"
    assert len(cfg_of(text).custom) == 2
    text, s = run(text, {"op": "delete_custom", "name": "健保卡號"})
    assert s == "刪除：健保卡號" and cfg_of(text).context.field_words["nhi"] == "健保卡號"


def test_add_hint_rejects_non_ascii_case_duplicate():
    # 設定載入時 ＰＩＮ碼 與 ｐｉｎ碼 視為同一個詞，畫面新增也要一樣擋下
    text, _ = run(REAL, {"op": "add_hint", "kind": "sensitive", "word": "ＰＩＮ碼", "type": "password"})
    with pytest.raises(EditError, match="這個詞已經有了"):
        run(text, {"op": "add_hint", "kind": "sensitive", "word": "ｐｉｎ碼", "type": "email"})
