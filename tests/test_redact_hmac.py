import pytest
from fastapi.testclient import TestClient

from log_dlp.config import parse_config
from log_dlp.detector import Finding, detect
from log_dlp.pipeline import process
from log_dlp.pseudonym import pseudonym
from log_dlp.redact import redact
from log_dlp.server import create_app, degraded
from log_dlp.watcher import ConfigWatcher

K = "k" * 32
NHI = "custom:\n  - {name: 健保卡號, field: nhi_no, action: hmac, prefix: NHI_}\n"


def _scan(text, cfg):
    return redact(text, detect(text, cfg), cfg)[0]


def test_tw_id_becomes_code():
    cfg = parse_config("", env={"DLP_PEPPER": K})
    out = _scan("身分證 A123456789", cfg)
    code = pseudonym(K, "tw_id", "A123456789", "ID_")
    assert out == "身分證 " + code and len(code) == len("ID_") + 12


def test_same_person_same_code_across_lines():
    cfg = parse_config("", env={"DLP_PEPPER": K})
    a = _scan("身分證 A123456789", cfg)
    b = _scan("身分證 a123456789", cfg)
    assert a == b and a.startswith("身分證 ID_")


def test_custom_field_rule_uses_whole_value():
    cfg = parse_config(NHI, env={"DLP_PEPPER": K})
    # 文字裡沒加引號的值在空白處結束，所以含空白的號碼用引號或 JSON
    out = _scan('nhi_no="0000 1234 5678" end', cfg)
    assert out == 'nhi_no="' + pseudonym(K, "健保卡號", "0000 1234 5678", "NHI_") + '" end'


def test_custom_field_rule_in_record():
    cfg = parse_config(NHI, env={"DLP_PEPPER": K})
    result = process({"log": "x", "nhi_no": "0000 1234 5678"}, cfg)
    assert result.redacted_record["nhi_no"] == pseudonym(K, "健保卡號", "0000 1234 5678", "NHI_")


def test_lone_surrogate_value_gets_code_not_error():
    # JSON 的 "\ud800" 會變成單獨的代理字元；整筆不能變成 [DLP_ERROR]
    cfg = parse_config(NHI, env={"DLP_PEPPER": K})
    result = process({"log": "x", "nhi_no": "0000\ud800"}, cfg)
    assert result.redacted_record["nhi_no"] == pseudonym(K, "健保卡號", "0000\ud800", "NHI_")


def test_url_encoded_same_code():
    cfg = parse_config("", env={"DLP_PEPPER": K})
    a = _scan("GET /q?id=%41123456789", cfg)
    b = _scan("GET /q?id=A123456789", cfg)
    assert a == b and "ID_" in a and "A123456789" not in a


def test_mixed_type_overlap_masks():
    cfg = parse_config("", env={"DLP_PEPPER": K})
    text = "v=A123456789"
    out, fs = redact(text, [Finding("tw_id", "regex", 2, 12, "hmac"),
                            Finding("member_no", "custom", 4, 12, "hmac")], cfg)
    assert out == "v=[tw_id]" and fs[0].action == "mask"


def test_same_type_overlap_keeps_code():
    cfg = parse_config("", env={"DLP_PEPPER": K})
    out, _ = redact("v=A123456789", [Finding("tw_id", "regex", 2, 12, "hmac"),
                                     Finding("tw_id", "keyword", 2, 12, "hmac")], cfg)
    assert out == "v=" + pseudonym(K, "tw_id", "A123456789", "ID_")


def test_same_type_partial_overlap_codes_the_number_inside():
    # 同類型、寬度不同的範圍合併後，代號只用段內那一個號碼算（跟查代號一樣），不是整段
    cfg = parse_config("", env={"DLP_PEPPER": K})
    out, fs = redact("v=A123456789 xy", [Finding("tw_id", "regex", 2, 12, "hmac"),
                                        Finding("tw_id", "keyword", 4, 15, "hmac")], cfg)
    assert out == "v=" + pseudonym(K, "tw_id", "A123456789", "ID_")
    assert fs[0].action == "hmac" and (fs[0].start, fs[0].end) == (2, len(out))


def test_merged_span_without_whole_number_masks():
    # 合併後的段裡找不到完整的號碼（後面黏著字母）→ 整段遮，不算代號
    cfg = parse_config("", env={"DLP_PEPPER": K})
    out, _ = redact("v=A123456789xy", [Finding("tw_id", "regex", 2, 12, "hmac"),
                                      Finding("tw_id", "keyword", 4, 14, "hmac")], cfg)
    assert out == "v=[tw_id]"


WIDE = ("builtin:\n  card_number: hmac\ncustom:\n"
        "  - {name: 健保卡號, field: nhi_no, action: hmac, prefix: NHI_}\n"
        "  - {name: 會員, pattern: 'M[0-9]{6}', action: hmac, prefix: MEM_}\n")
ID_CODE = pseudonym(K, "tw_id", "A123456789", "ID_")


def _record(rec):
    out = process(rec, parse_config(WIDE, env={"DLP_PEPPER": K})).redacted_record
    return {k: v for k, v in out.items() if k != "dlp"}


@pytest.mark.parametrize("rec, expected", [
    ({"id_no": "A123456789 (本人)"}, {"id_no": ID_CODE}),
    ({"id_no": ["A123456789"]}, {"id_no": ID_CODE}),
    ({"log": "GET /q?x=%E8%BA%AB%E5%88%86%E8%AD%89A123456789"}, {"log": "GET /q?x=" + ID_CODE}),
    ({"log": "GET /q?x=A123456789%20abc"}, {"log": "GET /q?x=" + ID_CODE}),
    ({"card_no": "4111111111111111 123"}, {"card_no": pseudonym(K, "card_number", "4111111111111111", "CARD_")}),
    ({"log": "GET /q?x=%E6%9C%83M123456"}, {"log": "GET /q?x=" + pseudonym(K, "會員", "M123456", "MEM_")}),
])
def test_wide_span_codes_only_the_number(rec, expected):
    # 範圍比號碼寬（附註、清單、URL 編碼片段、卡號後接其他數字）：代號要跟查代號換出來的一樣
    assert _record(rec) == expected


FULLWIDTH_ID = "Ａ１２３４５６７８９"


@pytest.mark.parametrize("rec, expected", [
    ({"id_no": FULLWIDTH_ID}, {"id_no": ID_CODE}),
    ({"log": '{"id_no": "' + FULLWIDTH_ID + '"}'}, {"log": '{"id_no": "' + ID_CODE + '"}'}),
    ({"log": "id_no=" + FULLWIDTH_ID.lower()}, {"log": "id_no=" + ID_CODE}),
])
def test_fullwidth_number_same_code_as_lookup(rec, expected):
    # 全形號碼要先轉成半形再找號碼，代號才會跟查代號（也會轉半形）換出來的一樣
    assert ID_CODE == pseudonym(K, "tw_id", FULLWIDTH_ID, "ID_")
    assert _record(rec) == expected


@pytest.mark.parametrize("rec, expected", [
    ({"id_no": "A123456789 B123456780"}, {"id_no": "[tw_id]"}),         # 段內兩個號碼
    ({"nhi_no": ["0000 1234"]}, {"nhi_no": "[健保卡號]"}),               # 自訂欄位的值是清單
    ({"nhi_no": {"no": "0000"}}, {"nhi_no": "[健保卡號]"}),             # 自訂欄位的值是物件
    ({"log": 'msg {"nhi_no": ["0000"]}'}, {"log": 'msg {"nhi_no": [健保卡號]}'}),
])
def test_ambiguous_span_masks(rec, expected):
    assert _record(rec) == expected


def test_preview_shows_placeholder_only():
    # 預覽（試跑、設定畫面、/scan）只顯示代號的樣子；遮法判斷與真正處理相同
    cfg = parse_config("", env={"DLP_PEPPER": K})
    text = "身分證 A123456789"
    assert redact(text, detect(text, cfg), cfg, preview=True)[0] == "身分證 ID_" + "*" * 12
    two = [Finding("tw_id", "regex", 2, 14, "hmac")]
    assert redact("v=A123456789xy", two, cfg, preview=True)[0] == "v=[tw_id]"
    no_pepper = parse_config("", env={})
    assert redact(text, detect(text, no_pepper), no_pepper, preview=True)[0] == "身分證 [tw_id]"


def test_custom_hmac_without_prefix_falls_back_to_mask():
    cfg = parse_config("custom:\n  - {name: member_no, pattern: 'M[0-9]{6}', action: hmac}\n",
                       env={"DLP_PEPPER": K})
    assert "member_no" not in cfg.hmac_prefix
    assert _scan("no M123456", cfg) == "no [member_no]"


def test_no_pepper_is_v040():
    cfg = parse_config("", env={})
    hmac_out = redact("x A123456789", [Finding("tw_id", "regex", 2, 12, "hmac")], cfg)[0]
    mask_out = redact("x A123456789", [Finding("tw_id", "regex", 2, 12, "mask")], cfg)[0]
    assert hmac_out == mask_out == "x [tw_id]"
    assert redact("x A123456789", [Finding("tw_id", "regex", 2, 12, "hmac")])[0] == "x [tw_id]"
    assert degraded(cfg) == ["hmac→mask"]
    assert degraded(parse_config("", env={"DLP_PEPPER": K})) == []


def test_degraded_only_when_some_type_uses_hmac():
    no_hmac = "builtin: {tw_id: mask, arc_id: mask}\n"
    assert degraded(parse_config(no_hmac, env={})) == []
    custom = no_hmac + "custom:\n  - {name: m, pattern: 'M[0-9]{6}', action: hmac, prefix: M_}\n"
    assert degraded(parse_config(custom, env={})) == ["hmac→mask"]


def test_healthz_degraded_dynamic(tmp_path, monkeypatch):
    p = tmp_path / "c.yaml"
    p.write_text("", encoding="utf-8")
    monkeypatch.delenv("DLP_PEPPER", raising=False)
    h = TestClient(create_app(ConfigWatcher(p, interval=0), None)).get("/healthz").json()
    assert h["status"] == "degraded" and h["degraded"] == ["hmac→mask"]
    monkeypatch.setenv("DLP_PEPPER", K)
    h = TestClient(create_app(ConfigWatcher(p, interval=0), None)).get("/healthz").json()
    assert "hmac→mask" not in h["degraded"] and h["status"] == "ok"


MEMBER = "custom:\n  - {name: member_no, field: member_no, action: hmac, prefix: MEM_}\n"


def _member(rec):
    res = process(rec, parse_config(MEMBER, env={"DLP_PEPPER": K}))
    return res.redacted_record, res.findings


def test_string_that_looks_like_list_gets_code():
    # 原本就是字串的 "[1]" 是一個號碼，不是清單：照樣換成代號
    out, _ = _member({"member_no": "[1]"})
    assert out["member_no"] == pseudonym(K, "member_no", "[1]", "MEM_")


@pytest.mark.parametrize("value", [[1], {"a": 1}, ("1",), {"1"}, frozenset({"1"})],
                         ids=["list", "dict", "tuple", "set", "frozenset"])
def test_real_list_value_is_masked(value):
    # 原始型別是清單／物件（tuple、set 也算清單；set 的順序每個行程不同，整段算代號不穩定）
    out, fs = _member({"member_no": value})
    assert out["member_no"] == "[member_no]"
    assert [f["action"] for f in fs] == ["mask"]


def test_bracket_value_in_text_is_masked():
    out, fs = _member({"log": "member_no=[1, 2]"})
    assert out["log"] == "member_no=[member_no]" and [f["action"] for f in fs] == ["mask"]


def test_quoted_bracket_string_in_text_gets_code():
    out, _ = _member({"log": 'member_no="[1]"'})
    assert out["log"] == 'member_no="' + pseudonym(K, "member_no", "[1]", "MEM_") + '"'


def test_fallback_records_mask_action():
    # 段內兩個號碼算不出代號，退回整段遮：紀錄寫實際用的 mask
    res = process({"id_no": "A123456789 B123456780"}, parse_config("", env={"DLP_PEPPER": K}))
    assert res.redacted_record["id_no"] == "[tw_id]"
    assert [f["action"] for f in res.findings] == ["mask"]


def test_no_pepper_records_mask_action():
    cfg = parse_config("builtin: {tw_id: hmac}\n", env={})
    text = "身分證 A123456789"
    out, fs = redact(text, detect(text, cfg), cfg)
    assert out == "身分證 [tw_id]" and [f.action for f in fs] == ["mask"]


def test_preview_keeps_hmac_action():
    cfg = parse_config("", env={"DLP_PEPPER": K})
    text = "身分證 A123456789"
    out, fs = redact(text, detect(text, cfg), cfg, preview=True)
    assert out == "身分證 ID_" + "*" * 12 and [f.action for f in fs] == ["hmac"]
