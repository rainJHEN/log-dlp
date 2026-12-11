import pytest

from log_dlp import default_config, detect
from log_dlp.config import parse_config
from log_dlp.detector import fold_fullwidth
from log_dlp.pseudonym import pseudonym
from log_dlp.redact import redact

cfg = default_config(env={})
K = "k" * 32


@pytest.mark.parametrize("text,type_,value", [
    ("身分證 Ａ１２３４５６７８９ 謝謝", "tw_id", "Ａ１２３４５６７８９"),
    ("我的身分證是Ａ123456789，", "tw_id", "Ａ123456789"),
    ("手機０９１２－３４５－６７８", "phone", "０９１２－３４５－６７８"),
    ("卡號４１１１　１１１１　１１１１　１１１１", "card_number", "４１１１　１１１１　１１１１　１１１１"),
    ("信箱ｔｅｓｔ＠ｅｘａｍｐｌｅ．ｃｏｍ", "email", "ｔｅｓｔ＠ｅｘａｍｐｌｅ．ｃｏｍ"),
])
def test_fullwidth_detected_and_original_span_replaced(text, type_, value):
    findings = detect(text, cfg)
    out, _ = redact(text, findings, cfg)
    assert [f.type for f in findings] == [type_]
    # 原文的全形號碼整段不見：finding 範圍就是原文中全形號碼的位置
    start = text.index(value)
    assert (findings[0].start, findings[0].end) == (start, start + len(value))
    assert value not in out
    assert out.startswith(text[:start]) and out.endswith(text[start + len(value):])


def test_fullwidth_code_equals_halfwidth_code():
    hcfg = parse_config("builtin:\n  tw_id: hmac\n", env={"DLP_PEPPER": K})  # 內建前綴 ID_
    text = "身分證 Ａ１２３４５６７８９"
    out, _ = redact(text, detect(text, hcfg), hcfg)
    assert out == "身分證 " + pseudonym(K, "tw_id", "A123456789", "ID_")


def test_fullwidth_not_sensitive_behaves_like_halfwidth():
    half = "訂單編號 4111111111111111"
    assert detect(half, cfg) == []  # 現況：句子提示「訂單編號」為不是個資，放行
    full = "訂單編號 ４１１１１１１１１１１１１１１１"
    assert detect(full, cfg) == []


def test_fold_keeps_length_and_fullwidth_backslash():
    raw = "Ａ＼ｎ　"
    folded = fold_fullwidth(raw)
    assert len(folded) == len(raw)
    assert folded == "A＼n "
    assert fold_fullwidth("中文，ＯＫ！") == "中文,OK!"


def _custom(pattern):
    return parse_config("custom:\n  - name: 會員號\n    pattern: '" + pattern + "'\n    action: mask\n", env={})


def test_fullwidth_custom_pattern_still_matches_original_text():
    # v0.5.0 寫給全形字的自訂規則照樣有效，而且只有一筆（原文與半形檢視都中時去重）
    text = "會員１２３４ 登入"
    found = detect(text, _custom("會員[０-９]{4}"))
    assert [(f.type, text[f.start:f.end]) for f in found] == [("會員號", "會員１２３４")]


def test_halfwidth_custom_pattern_matches_fullwidth_input():
    text = "代碼 ＭＥＭ１２３４ 結束"
    found = detect(text, _custom("MEM" + chr(92) + "d{4}"))
    assert [(f.type, text[f.start:f.end]) for f in found] == [("會員號", "ＭＥＭ１２３４")]


def test_halfwidth_custom_pattern_single_finding_on_halfwidth_input():
    text = "代碼 MEM1234 結束"
    found = detect(text, _custom("MEM" + chr(92) + "d{4}"))
    assert [(f.type, text[f.start:f.end]) for f in found] == [("會員號", "MEM1234")]


@pytest.mark.parametrize("allow", ["Ａ１２３４５６７８９", "A123456789"])
def test_allow_pattern_releases_fullwidth_id(allow):
    acfg = parse_config("allowlist:\n  patterns: ['" + allow + "']\n", env={})
    assert detect("身分證 Ａ１２３４５６７８９", acfg) == []


def _hints(sensitive, not_sensitive):
    return parse_config("context:\n  sensitive:\n    '" + sensitive + "': tw_id\n"
                        "  not_sensitive: ['" + not_sensitive + "']\n", env={})


FW_HINTS = _hints("會員ＩＤ", "訂單（內部）")
HW_HINTS = _hints("會員ID", "訂單(內部)")


@pytest.mark.parametrize("hcfg", [FW_HINTS, HW_HINTS], ids=["fullwidth-hint", "halfwidth-hint"])
@pytest.mark.parametrize("number", ["A123456788", "Ａ１２３４５６７８８"])
def test_sensitive_hint_catches_checksum_failing_id(hcfg, number):
    text = "會員ＩＤ " + number + " ok"
    found = detect(text, hcfg)
    assert [(f.type, f.detector, text[f.start:f.end]) for f in found] == [("tw_id", "context", number)]


@pytest.mark.parametrize("hcfg", [FW_HINTS, HW_HINTS], ids=["fullwidth-hint", "halfwidth-hint"])
@pytest.mark.parametrize("number", ["A123456789", "Ａ１２３４５６７８９"])
def test_not_sensitive_hint_releases_number(hcfg, number):
    assert detect("訂單（內部） " + number + " x", hcfg) == []


# --- URL 編碼片段裡的全形號碼（Ruling 9）：片段在未折疊的文字上找，解碼後再折半形比對 ---
from urllib.parse import quote  # noqa: E402

FW_ID = "Ａ１２３４５６７８９"  # 全形 A123456789
FW_EMAIL = "".join(chr(ord(c) + 0xFEE0) for c in "test@example.com")


def test_percent_encoded_fullwidth_id_detected_with_same_code():
    hcfg = parse_config("builtin:\n  tw_id: hmac\n", env={"DLP_PEPPER": K})
    text = "GET /search?q=" + quote(FW_ID) + " 200"
    out, _ = redact(text, detect(text, hcfg), hcfg)
    assert out == "GET /search?q=" + pseudonym(K, "tw_id", "A123456789", "ID_") + " 200"


def test_percent_encoded_fullwidth_email_detected():
    text = "POST /login?username=" + quote(FW_EMAIL) + " 200"
    found = detect(text, cfg)
    assert [(f.type, text[f.start:f.end]) for f in found] == [("email", quote(FW_EMAIL))]


def test_percent_encoded_fullwidth_id_with_trailing_space_escape():
    text = "q=" + FW_ID + "%20x"
    found = detect(text, cfg)
    # 與半形 q=A123456789%20x 相同：號碼本身與整個編碼片段各一筆，輸出只剩一個遮罩
    assert {f.type for f in found} == {"tw_id"}
    assert redact(text, found, cfg)[0] == "q=[tw_id]"


def test_fullwidth_plus_in_sentence_masks_only_the_id():
    text = "我的身分證是" + FW_ID + "，評價Ａ＋，謝謝"
    found = detect(text, cfg)
    assert [(f.type, text[f.start:f.end]) for f in found] == [("tw_id", FW_ID)]
    out, _ = redact(text, found, cfg)
    assert out == "我的身分證是[tw_id]，評價Ａ＋，謝謝"


def test_fullwidth_percent_is_not_url_encoding():
    # 全形 ％４１ 不是 URL 編碼：不可解成 A 再湊出身分證號
    text = "代碼 ％４１123456789 x"
    assert detect(text, cfg) == []


def test_fullwidth_custom_pattern_matches_inside_percent_encoded_segment():
    # 解碼後的原文與半形檢視都比對（Ruling 4）：只寫全形的自訂規則在 URL 編碼片段裡也有效
    # 片段裡直接寫的全形字和編碼過的全形字混在一起（會員１２%EF%BC%93４）
    seg = "會員１２" + quote("３") + "４"
    text = "GET /s?q=" + seg + " 200"
    found = detect(text, _custom("會員[０-９]{4}"))
    assert [(f.type, text[f.start:f.end]) for f in found] == [("會員號", seg)]
