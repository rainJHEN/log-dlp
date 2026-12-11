import pytest

from log_dlp import default_config, detect
from log_dlp.config import parse_config
from log_dlp.detector.builtin import keyword_type
from log_dlp.pipeline import process
from log_dlp.redact import redact

CFG = default_config(env={})


@pytest.mark.parametrize("text,value", [
    ("新用戶: {'password': 'U51Br4Z3@Q'}", "U51Br4Z3@Q"),
    ('{"password": "t@_qxDq7@H7C"}', "t@_qxDq7@H7C"),
    ("GET /login?user=a&password=r@+6LuX&next=1 HTTP/1.1", "r@+6LuX"),
    ("PWD: hunter2, ok", "hunter2"),
    ("password=abc) tail", "abc"),
    ("password: my pass word", "my"),  # 規格 5.2 已知缺口：未加引號含空白只處理第一個字
])
def test_password_by_key(text, value):
    f = [f for f in detect(text, CFG) if f.type == "password"]
    assert [text[x.start:x.end] for x in f] == [value] and f[0].detector == "keyword"


def test_numeric_cvv_value():
    text = '{"cvv": 608, "amount": 6800}'
    assert [text[f.start:f.end] for f in detect(text, CFG) if f.type == "cvv"] == ["608"]


def test_record_key_makes_whole_value_sensitive():
    assert [(f.type, f.start, f.end) for f in detect("hunter2", CFG, key="Password")] == [("password", 0, 7)]


def test_custom_pattern_and_field():
    cfg = parse_config("custom:\n  - {name: exam_ticket, pattern: 'EX\\d{8}', action: mask}\n"
                       "  - {name: member_no, field: member_no, action: hmac}\n", env={})
    text = "ticket=EX20261019 member_no=M-77 ok"
    got = {(f.type, text[f.start:f.end], f.detector) for f in detect(text, cfg)}
    assert {("exam_ticket", "EX20261019", "custom"), ("member_no", "M-77", "custom")} <= got


def test_allow_field_in_text_and_record_key():
    text = "rid=4111111111111111 card=4111111111111111"
    got = [text[f.start:f.end] for f in detect(text, CFG)]
    assert got.count("4111111111111111") == 1 and text.index("card=") < detect(text, CFG)[0].start
    assert detect("4111111111111111", CFG, key="trace_id") == []


@pytest.mark.parametrize("text,expected", [
    ("x-api-key: smsk-7f3a9c1e5b2d8f4a6c0e9b1d", [("api_key", "smsk-7f3a9c1e5b2d8f4a6c0e9b1d")]),
    ("{'x-api-key': 'smsk-7f3a9c1e5b2d8f4a6c0e9b1d'}", [("api_key", "smsk-7f3a9c1e5b2d8f4a6c0e9b1d")]),
    ("{'old_password': 'Aa123456', 'new_password': 'Bb654321'}", [("password", "Aa123456"), ("password", "Bb654321")]),
    ("user-password=abc", [("password", "abc")]),
    ("x-api-key-id: 123", []),
    ("password_hint=生日", []),
])
def test_prefixed_and_hyphenated_keys(text, expected):
    assert [(f.type, text[f.start:f.end]) for f in detect(text, CFG)] == expected


@pytest.mark.parametrize("text", ["a-" * 20000, "ab--" * 10000 + "x"], ids=["short-segments", "double-hyphens"])
def test_long_hyphenated_runs_stay_linear(text):
    import time
    t = time.perf_counter()
    detect(text, CFG)
    assert time.perf_counter() - t < 2


def test_many_segment_key_still_matches_last_segments():
    text = "a-b-c-d-e-f-g-h-i-j-k-l-x-api-key: smsk-7f3a9c1e5b2d8f4a6c0e9b1d"
    assert [(f.type, text[f.start:f.end]) for f in detect(text, CFG)] == [("api_key", "smsk-7f3a9c1e5b2d8f4a6c0e9b1d")]


def test_hyphenated_key_also_matches_custom_field_after_last_hyphen():
    cfg = parse_config("custom:\n  - {name: member_no, field: member_no, action: hmac}\n", env={})
    text = "x-member_no=ABC123 ok"
    assert [(f.type, text[f.start:f.end]) for f in detect(text, cfg)] == [("member_no", "ABC123")]


def test_hyphenated_key_keeps_sensitive_hint_after_last_hyphen():
    plain, prefixed = "id_no: T261093159", "x-id_no: T261093159"
    got = sorted((f.type, f.detector, prefixed[f.start:f.end]) for f in detect(prefixed, CFG))
    assert got == sorted((f.type, f.detector, plain[f.start:f.end]) for f in detect(plain, CFG))
    assert ("tw_id", "context", "T261093159") in got


def test_hyphenated_key_after_last_hyphen_never_releases():
    text = "x-rid=T261093159"
    assert [(f.type, text[f.start:f.end]) for f in detect(text, CFG)] == [("tw_id", "T261093159")]


def test_find_values_emits_uncertain_key_after_last_hyphen():
    from log_dlp.detector.fields import find_values
    got = [(k, ks, certain) for k, _, _, _, ks, _, certain, _ in find_values("a-x-member_no=1 plain=2")]
    assert got == [("a-x-member_no", 0, True), ("member_no", 4, False), ("plain", 16, True)]


def test_keyword_type_case_insensitive():
    assert keyword_type("Authorization") == "api_key"
    assert keyword_type("CVV2") == "cvv"
    assert keyword_type("username") is None


def test_keyword_action_off_disables():
    cfg = parse_config("builtin:\n  password: 'off'\n", env={})
    assert detect("password=abc", cfg) == []
    assert detect("abc", cfg, key="password") == []


def test_record_key_custom_field():
    cfg = parse_config("custom:\n  - {name: member_no, field: Member_No, action: hmac}\n", env={})
    got = [(f.type, f.detector, f.action) for f in detect("M-77", cfg, key="MEMBER_NO")]
    assert got == [("member_no", "custom", "hmac")]


def test_empty_value_ignored():
    assert detect('{"password": ""} password=', CFG) == []


def test_record_key_custom_field_does_not_hide_builtin():
    cfg = parse_config("custom:\n  - {name: member_no, field: member_no, action: report}\n", env={})
    got = {(f.type, f.action) for f in detect("A123456789", cfg, key="member_no")}
    assert {("member_no", "report"), ("tw_id", "hmac")} <= got


@pytest.mark.parametrize("text,value", [
    ('{"secret": {"a": "x"}, "ok": 1}', '{"a": "x"}'),
    ('{"password": ["a", "b"]}', '["a", "b"]'),
    ('{"password": true}', "true"),
    ('{"password": {"a": "x}"}, "ok": 1}', '{"a": "x}"}'),
    ('password: {"a": "x"', '{"a": "x"'),
    ("password: 'abc def ghi\nnext line", "abc def ghi"),
    ('{"password": "ab\\"cd"}', 'ab\\"cd'),
])
def test_value_boundaries(text, value):
    f = [f for f in detect(text, CFG) if f.type in ("password", "api_key")]
    assert [text[x.start:x.end] for x in f] == [value]


@pytest.mark.parametrize("text,expected", [
    ("驗證失敗 body={'username': 'a', 'password': 'U51Br4Z3@Q', 'cvv': 608}",
     [("password", "U51Br4Z3@Q"), ("cvv", "608")]),
    ("headers={'host': 'x', 'authorization': 'Bearer opaqueTok123'}", [("api_key", "opaqueTok123")]),
    ('{"user": {"password": "hunter2"}, "x": 1}', [("password", "hunter2")]),
    ("{'msg': 'retry password=hunter2 ok'}", [("password", "hunter2")]),
    ("path=/a?password=hunter2&x=1", [("password", "hunter2")]),
])
def test_nested_keys_inside_values_are_scanned(text, expected):
    got = [(f.type, text[f.start:f.end]) for f in detect(text, CFG) if f.detector == "keyword"]
    assert got == expected


def test_nested_custom_field_inside_value():
    cfg = parse_config("custom:\n  - {name: member_no, field: member_no, action: hmac}\n", env={})
    text = "data={'member_no': 'M-77'}"
    assert [(f.type, text[f.start:f.end]) for f in detect(text, cfg)] == [("member_no", "M-77")]


@pytest.mark.parametrize("text,types", [
    ("rid='abc card=4111111111111111 id A123456789", {"tw_id", "card_number"}),
    ("rid={ user A123456789 card 4111111111111111\nnext A123456789", {"tw_id", "card_number"}),
    ("trace_id=[it's A123456789", {"tw_id"}),
])
def test_unterminated_allow_field_value_does_not_suppress_later_findings(text, types):
    assert types <= {f.type for f in detect(text, CFG)}


def test_unterminated_allow_value_keeps_every_later_tw_id():
    text = "rid={ user A123456789 card 4111111111111111\nnext A123456789"
    assert [text[f.start:f.end] for f in detect(text, CFG) if f.type == "tw_id"] == ["A123456789"] * 2


def test_terminated_allow_field_value_still_allowed():
    assert detect("rid='a A123456789' card={x: [4111111111111111]} ok", CFG)[0].type == "card_number"
    assert detect("rid='a A123456789' trace_id={u: A123456789} ok", CFG) == []


@pytest.mark.parametrize("text,leak", [
    ("msg='rid={' card=4111111111111111 x='}'", "4111111111111111"),
    ('msg="see rid=[" id A123456789 "]"', "A123456789"),
    ("note=\"x rid='\" A123456789 \"'\"", "A123456789"),
])
def test_nested_value_span_clamped_to_enclosing_value(text, leak):
    assert leak not in redact(text, detect(text, CFG))[0]


@pytest.mark.parametrize("text", [
    "{'a': " * 8333,
    "k=[" * 16666,
    "{'a': " * 8333 + "1" + "}" * 8333,
], ids=["open-dicts", "open-lists", "closed-dicts"])
def test_nested_scanning_is_not_quadratic(text):
    import time
    t = time.perf_counter()
    redact(text, detect(text, CFG))
    assert time.perf_counter() - t < 2


@pytest.mark.parametrize("text,secrets", [
    ("""send: b'{"cvv": "803", "a": 1}'""", ["803"]),
    ('''send: b"{'password': 'hunter2'}"''', ["hunter2"]),
    ('payload="{\\"cvv\\": \\"803\\", \\"password\\": \\"hunter2\\"}"', ["803", "hunter2"]),
    ('{"payload": "{\\"cvv\\": \\"803\\"}"}', ["803"]),
])
def test_keys_inside_bytes_repr_and_escaped_json(text, secrets):
    found = {text[f.start:f.end] for f in detect(text, CFG) if f.type in ("cvv", "password")}
    assert set(secrets) <= found


def test_escaped_json_levels_and_unterminated():

    def red(text):
        return redact(text, detect(text, CFG))[0]
    # 兩層跳脫
    assert "hunter2" not in red('{"p": "{\\"inner\\": \\"{\\\\\\"password\\\\\\": \\\\\\"hunter2\\\\\\"}\\"}"}')
    # 值內更深層的跳脫引號是內容，不是結尾
    assert red('payload="{\\"password\\": \\"ab\\\\\\"cd\\"}"') == 'payload="{\\"password\\": \\"[REDACTED]\\"}"'
    # 沒有結尾：到行尾
    assert red('payload="{\\"password\\": \\"ab cd\nnext') == 'payload="{\\"password\\": \\"[REDACTED]\nnext'
    # 反斜線後不是引號：照舊
    assert red(r"path=C:\Users\name=x") == r"path=C:\Users\name=x"


def test_key_after_json_escaped_newline_or_tab():
    import json
    text = json.dumps({"msg": 'a="1"\npassword=hunter2\tcvv=803\r\npin=1234'})
    out = redact(text, detect(text, CFG))[0]
    assert "hunter2" not in out and "803" not in out
    pretty = json.dumps({"body": json.dumps({"a": 1, "password": "hunter2"}, indent=2)})
    assert "hunter2" in {pretty[f.start:f.end] for f in detect(pretty, CFG)}



@pytest.mark.parametrize("record,secret", [
    ({"msg": "line1\nA123456789"}, "A123456789"),          # 跳脫換行後緊接號碼
    ({"msg": "rid=abc\nid_no=A123456789"}, "A123456789"),  # 白名單值不跨跳脫換行
    ({"msg": "rid=abc\npassword=hunter2"}, "hunter2"),
    ({"msg": "trace\t0912345678"}, "0912345678"),
    ({"msg": "訂單編號\nA123456789"}, "A123456789"),         # 句子提示不跨（跳脫）換行
])
def test_json_escaped_newline_is_a_boundary(record, secret):
    import json
    text = json.dumps(record, ensure_ascii=False)
    assert secret not in redact(text, detect(text, CFG))[0], text


def test_literal_backslash_in_bare_sensitive_value_masks_whole_value():
    text = r"password=ab\ncd x"
    assert redact(text, detect(text, CFG))[0] == "password=[REDACTED] x"


def test_sms_debug_line_keeps_header_names():
    # 9-14：沒加引號的值遇到字面上的 \r\n、後面緊接下一個欄位名稱時就停，header 名稱不再被包進遮罩
    text = r"send: b'POST /sms HTTP/1.1\r\nx-api-key: smsk-abc123\r\nAuthorization: Bearer tok123456\r\nContent-Length: 98\r\n'"
    assert redact(text, detect(text, CFG))[0] == (
        r"send: b'POST /sms HTTP/1.1\r\nx-api-key: [REDACTED]\r\nAuthorization: Bearer [REDACTED]\r\nContent-Length: 98\r\n'")


@pytest.mark.parametrize("text,out", [
    (r"token=abc\nuser=bob", r"token=[REDACTED]\nuser=bob"),
    (r"token=abc\r\n\r\nuser: bob", r"token=[REDACTED]\r\n\r\nuser: bob"),
    (r"password=ab\ncd\nuser=x", r"password=[REDACTED]\nuser=x"),        # 後面不是欄位名稱的 \n 照遮
    (r"password=ab\\nuser=x", r"password=[REDACTED]"),                   # 跳脫的反斜線加 n，不是換行
    (r"Authorization: Basic dXNlcjpwYXNz\r\nHost: x", r"Authorization: Basic [REDACTED]\r\nHost: x"),
])
def test_bare_value_stops_at_escaped_newline_before_key(text, out):
    assert redact(text, detect(text, CFG))[0] == out


@pytest.mark.parametrize("text", [
    "token=a" + r"\r\n" * 50_000 + "x",
    r"token=a\nb=c" * 20_000,
    "token=a" + "\\" * 100_000 + "n",
], ids=["crlf-run", "many-keys", "backslash-run"])
def test_escaped_newline_cuts_stay_fast(text):
    import time
    t0 = time.perf_counter()
    detect(text, CFG)
    assert time.perf_counter() - t0 < 3


@pytest.mark.parametrize("text,secret", [
    ("msg=password: hunter2 ok", "hunter2"),   # 無引號值不吞掉跨出其終點的鍵
    ("user=x:cvv: 803", "803"),
    (r'{"x": "card_no=sk_test_abcdefghijklmnop1234\n0912+345+678\nSKU = \"4111 1111 1111 1111\nnext"}',
     "4111 1111 1111 1111"),
])
def test_bare_value_does_not_swallow_following_key(text, secret):
    assert secret not in redact(text, detect(text, CFG))[0]


def test_long_backslash_runs_stay_linear():
    # 量「輸入變 4 倍時花的時間比」而不是絕對秒數：各台機器快慢不同；線性約 4，平方級約 16。
    # 小、大輸入緊接著各跑一次算一個比值，取 3 次中最小的：CPU 持續滿載後會降頻，前後分開量會失真。
    # 另加一個很寬的絕對上限，防止整個測試卡住
    import time

    def make(n):
        return "x=" + chr(92) * n + '"' + (" " + chr(92) * 3000) * (n // 800)

    def elapsed(text):
        t0 = time.perf_counter()
        detect(text, CFG)
        return time.perf_counter() - t0

    start = time.perf_counter()
    small, large = make(1600), make(6400)  # 長度約 4 倍（7605 → 30411 字）
    assert min(elapsed(large) / elapsed(small) for _ in range(3)) < 8
    assert time.perf_counter() - start < 30


@pytest.mark.parametrize("text,secret", [
    # 跳脫換行後拆出的鍵名、跨出無引號值的鍵只用來加遮，不用來放行
    (r"path=C:\logs\nrid=A123456789", "A123456789"),
    (r'{"msg": "a\\nrid=A123456789"}', "A123456789"),
    ("msg=rid: A123456789", "A123456789"),
    ("msg=order_no: 4111111111111111", "4111111111111111"),
    # 層數較少的引號表示外層字串已結束：白名單不跨過去
    (r'rid=\"abc" password=hunter2 x=\"y\"', "hunter2"),
    # \' 多半是撇號（JSON 不跳脫單引號），不當成引號值的起點
    (r"rid=\'abc password=hunter2 msg=don\'t", "hunter2"),
    # 沒有結尾的跳脫引號值：「不是個資」只到嚴格終點
    (r"order_no: \"4111111111111111|A123456789", "A123456789"),
    (r"order_no: \'A12345678 A123456789", "A123456789"),
])
def test_uncertain_keys_and_escaped_values_do_not_release(text, secret):
    assert secret not in redact(text, detect(text, CFG))[0], text


def test_allow_end_never_passes_value_end():
    from log_dlp.detector.fields import find_values
    b = chr(92)  # 反斜線
    for text in ["'}}brid=a=" + b * 2 + '"' + b + '"' + b + '"' + b * 2 + '"[',
                 "bn=" + b + "axn: " + b * 2 + '"' + b + '"' + b * 2 + '"' + b + '"' + b * 2 + '"{']:
        for _, s, e, allow_end, *_ in find_values(text):
            assert s <= allow_end <= e, text


def test_uncertain_not_sensitive_field_still_shields_from_outer_field():
    text = r'{"tracking_no": "x\norder_id=[1\nlog=0912+345+678\nend"}'
    assert "0912+345+678" not in redact(text, detect(text, CFG))[0]


def test_many_unterminated_escape_levels_stay_fast():
    import time
    text = "".join("a=" + "\\" * (2 * k + 1) + '"x ' for k in range(400))
    t0 = time.perf_counter()
    detect(text, CFG)
    assert time.perf_counter() - t0 < 1


def test_quoted_key_after_escaped_backslash_n_is_uncertain():
    text = r'x\\n"rid": "A123456789"'  # 跳脫的反斜線加 n，不是跳脫換行
    assert "A123456789" not in redact(text, detect(text, CFG))[0]


def test_quote_heavy_line_memory_stays_linear():
    import tracemalloc
    text = "a=" + chr(92) + '"' + '"' * 300_000
    tracemalloc.start()
    detect(text, CFG)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert peak < 60 * len(text)


def test_key_starting_with_escape_letter_is_uncertain():
    text = "x" + chr(92) + "rid=A123456789"  # 可能是 \r 加 id，也可能是 rid
    assert "A123456789" not in redact(text, detect(text, CFG))[0]


def test_quote_run_scan_matches_reference_on_random_strings():
    # 引號前的反斜線數：每個 " 一筆、反斜線數取「緊貼在前面的整段」，與逐字往回數的結果相同
    import random
    from log_dlp.detector.fields import _QUOTE_RUN
    rng = random.Random(7)
    for _ in range(2000):
        text = "".join(rng.choice([chr(92), '"', "a", " "]) for _ in range(rng.randint(0, 40)))
        want = []
        for i, c in enumerate(text):
            if c == '"':
                j = i
                while j > 0 and text[j - 1] == chr(92):
                    j -= 1
                want.append((j, i - j))
        got = [(m.start(), len(m.group(1))) for m in _QUOTE_RUN.finditer(text)]
        assert got == want, text


def test_quote_after_long_backslash_tail_stays_linear():
    # 長反斜線串後面沒有引號：每個位置都往後掃到底會變平方級
    import time
    b = chr(92)

    def elapsed(n):
        text = "x=" + b * 10 + '" ' + b * n
        t0 = time.perf_counter()
        detect(text, CFG)
        return time.perf_counter() - t0

    start = time.perf_counter()
    assert min(elapsed(24000) / elapsed(6000) for _ in range(3)) < 8
    assert elapsed(24000) < 1
    assert time.perf_counter() - start < 30


@pytest.mark.parametrize("text,expected", [
    ("Authorization: Bearer d9Fq2Lx7Rb4Tz8Wm1Kc6Np3Hs5Vy0Ga next", "Authorization: Bearer [REDACTED] next"),
    ("headers={'authorization': 'Bearer opaqueTok123'}", "headers={'authorization': 'Bearer [REDACTED]'}"),
    ("Authorization: Basic dXNlcjpwYXNz== x", "Authorization: Basic [REDACTED] x"),
    ("Proxy-Authorization: Token abc.def", "Proxy-Authorization: Token [REDACTED]"),
    ("authorization=abc123", "authorization=[REDACTED]"),
])
def test_authorization_keeps_scheme(text, expected):
    assert redact(text, detect(text, CFG), CFG)[0] == expected


def test_authorization_bearer_jwt_keeps_scheme():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-_123"
    text = f"Authorization: Bearer {jwt} next"
    assert redact(text, detect(text, CFG), CFG)[0] == "Authorization: Bearer [REDACTED] next"


def test_record_key_authorization_keeps_scheme():
    text = "Bearer opaqueTok123"
    assert [(f.type, text[f.start:f.end]) for f in detect(text, CFG, key="Authorization")] == [
        ("api_key", "opaqueTok123")]


@pytest.mark.parametrize("text,secret", [
    ("Authorization: d9Fq2Lx7Rb4Tz8Wm1Kc6Np3Hs5Vy0Ga from 10.0.0.1", "d9Fq2Lx7Rb4Tz8Wm1Kc6Np3Hs5Vy0Ga"),
    ("authorization=abc123secret user=bob", "abc123secret"),
])
def test_authorization_without_known_scheme_masks_value(text, secret):
    assert secret not in redact(text, detect(text, CFG), CFG)[0]


@pytest.mark.parametrize("text,expected", [
    ("authorization: bearer opaqueTok123 x", "authorization: bearer [REDACTED] x"),
    ("Authorization: Tokenizer opaqueTok123", "Authorization: [REDACTED]"),
])
def test_authorization_scheme_list_case_insensitive_whole_word(text, expected):
    assert redact(text, detect(text, CFG), CFG)[0] == expected


@pytest.mark.parametrize("text,expected", [
    ("Authorization: AWS4-HMAC-SHA256 Credential=AKID/20261024/x/s3/aws4_request, "
     "SignedHeaders=host;x-amz-date, Signature=abcdef0123 next",
     "Authorization: AWS4-HMAC-SHA256 [REDACTED] next"),
    ('Authorization: Digest username="u", response="abc"', "Authorization: Digest [REDACTED]"),
    ("Authorization: Tokenizer abcdefgh123 x", "Authorization: [REDACTED] x"),
    ("authorization=abc123secret user=bob", "authorization=[REDACTED] user=bob"),
    ("Authorization: d9Fq2Lx7Rb4Tz8Wm1Kc6Np3Hs5Vy0Ga from 10.0.0.1", "Authorization: [REDACTED] from 10.0.0.1"),
])
def test_unquoted_authorization_param_list_and_unknown_scheme(text, expected):
    assert redact(text, detect(text, CFG), CFG)[0] == expected


def test_detect_marks_container_from_original_type():
    cfg = parse_config("custom:\n  - {name: member_no, field: member_no, action: hmac, prefix: MEM_}\n", env={})
    assert [f.container for f in detect("[1]", cfg, key="member_no", container=True)] == [True]
    assert [f.container for f in detect("[1]", cfg, key="member_no")] == [False]
    assert [f.container for f in detect("member_no=[1, 2]", cfg)] == [True]
    assert [f.container for f in detect('member_no="[1]"', cfg)] == [False]
    assert [f.container for f in detect('{"member_no": ["1"]}', cfg)] == [True]


def test_quoted_authorization_in_escaped_json_keeps_escape():
    # 跳脫過的 JSON 字串：引號值的遮罩不可吃掉結尾跳脫引號前的反斜線
    b = chr(92)
    text = ('payload="{' + b + '"Authorization' + b + '": ' + b + '"Bearer d9Fq2Lx7Rb4Tz8Wm1Kc6Np3Hs5Vy0Ga'
            + b + '", ' + b + '"x' + b + '": 1}"')
    expected = ('payload="{' + b + '"Authorization' + b + '": ' + b + '"Bearer [REDACTED]'
                + b + '", ' + b + '"x' + b + '": 1}"')
    assert redact(text, detect(text, CFG), CFG)[0] == expected


def test_quoted_authorization_masks_to_value_end():
    text = "headers={'Authorization': 'Bearer opaqueTok123 extraSecret'}"
    assert redact(text, detect(text, CFG), CFG)[0] == "headers={'Authorization': 'Bearer [REDACTED]'}"


def _red(text, cfg=CFG):
    return redact(text, detect(text, cfg), cfg)[0]


def test_empty_quoted_value_followed_by_text_is_masked():
    # password=""hunter2：空引號值後緊接文字，把那段文字當成值（只加遮）
    assert _red('password=""hunter2 next=1') == 'password=""[REDACTED] next=1'
    assert _red("password=''hunter2, ok") == "password=''[REDACTED], ok"
    b = chr(92)
    text = "password=" + b + '"' + b + '"hunter2 x'
    assert _red(text) == "password=" + b + '"' + b + '"[REDACTED] x'


def test_empty_quoted_value_followed_by_separator_adds_nothing():
    assert _red('password="" next=1') == 'password="" next=1'
    assert _red('{"password": "", "next": 1}') == '{"password": "", "next": 1}'
    assert _red('password="",next=1') == 'password="",next=1'


def test_empty_quoted_value_run_is_never_released():
    # rid 在白名單、order_id 是「不是個資」：空引號後的文字不因此放行
    assert _red('rid=""4111111111111111 x') == 'rid=""************1111 x'
    assert "A123456789" not in _red('order_id=""A123456789 x')
    assert _red('rid=""abc x') == 'rid=""abc x'


# v0.6.3 #5：少見的 Authorization 寫法
@pytest.mark.parametrize("text,expected", [
    ("Authorization: ＢＥＡＲＥＲ　opaqueTok123 x", "Authorization: ＢＥＡＲＥＲ　[REDACTED] x"),
    ("Authorization: Ｂｅａｒｅｒ ｏｐａｑｕｅＴｏｋ１２３ x", "Authorization: Ｂｅａｒｅｒ [REDACTED] x"),
    ("Authorization: Bearer　opaqueTok123 x", "Authorization: Bearer　[REDACTED] x"),
    ("Authorization: ｂａｓｉｃ dXNlcjpwYXNz x", "Authorization: ｂａｓｉｃ [REDACTED] x"),
])
def test_authorization_fullwidth_scheme_keeps_scheme(text, expected):
    assert _red(text) == expected


def test_authorization_fullwidth_record_key():
    text = "Ｂｅａｒｅｒ　opaqueTok123"
    assert [text[f.start:f.end] for f in detect(text, CFG, key="Authorization")] == ["opaqueTok123"]


@pytest.mark.parametrize("text,expected", [
    ('Authorization: Bearer "opaque tok123" x', "Authorization: Bearer [REDACTED] x"),
    ("Authorization: Basic 'dXNlcjpwYXNz' x", "Authorization: Basic [REDACTED] x"),
    ('Authorization: Bearer "opaqueTok123", next=1', "Authorization: Bearer [REDACTED], next=1"),
    ('Authorization: Bearer "opaqueTok123', "Authorization: Bearer [REDACTED]"),  # 引號沒結尾：遮到空白
])
def test_authorization_quoted_credential_after_scheme(text, expected):
    assert _red(text) == expected


@pytest.mark.parametrize("text,expected", [
    ("Authorization: Custom ab:cd x", "Authorization: [REDACTED] x"),
    ("Authorization: Custom ab:cd&x=1", "Authorization: [REDACTED]&x=1"),
    ("Authorization: Custom abc, next", "Authorization: [REDACTED], next"),
    ("Authorization: MyScheme-V2 k1;rest", "Authorization: [REDACTED];rest"),
    ("authorization=Custom user=bob", "authorization=[REDACTED] user=bob"),  # 下一個字像新欄位：不遮
    ("authorization=Custom user: bob", "authorization=[REDACTED] user: bob"),
    # 第一個字本身像憑證（不是 scheme 的長相）：照舊只遮它
    ("Authorization: d9Fq2Lx7Rb4Tz8Wm1Kc6Np3Hs5Vy0Ga from 10.0.0.1", "Authorization: [REDACTED] from 10.0.0.1"),
    ("authorization=abc123secret user=bob", "authorization=[REDACTED] user=bob"),
    ("authorization=abc123secret next", "authorization=[REDACTED] next"),
])
def test_authorization_unknown_scheme_masks_next_word(text, expected):
    assert _red(text) == expected


# #8 × #5：空引號後緊接 Authorization 的值（值是無引號值，不可再用前一個字是不是引號來猜）
@pytest.mark.parametrize("text,expected", [
    ('Authorization=""Bearer tok123', 'Authorization=""Bearer [REDACTED]'),
    ('Authorization=""Bearer tok123 next=1', 'Authorization=""Bearer [REDACTED] next=1'),
    ("proxy-authorization=''Basic dXNlcjpw x", "proxy-authorization=''Basic [REDACTED] x"),
    ('Authorization=""Custom tok123 x', 'Authorization=""[REDACTED] x'),
    ('Authorization=""d9Fq2Lx7Rb4Tz8Wm x', 'Authorization=""[REDACTED] x'),
    ('Authorization=""ＢＥＡＲＥＲ　tok123 x', 'Authorization=""ＢＥＡＲＥＲ　[REDACTED] x'),
])
def test_authorization_after_empty_quotes(text, expected):
    found = detect(text, CFG)
    assert all(f.start <= f.end for f in found)
    assert _red(text) == expected


# #5(b) × #8：憑證是空引號後緊接文字；未知 scheme 後接加引號的憑證
@pytest.mark.parametrize("text,expected", [
    ('Authorization: Bearer ""tok123456 x', "Authorization: Bearer [REDACTED] x"),
    ("Authorization: Basic ''dXNlcjpw x", "Authorization: Basic [REDACTED] x"),
    ('Authorization: Bearer "" x', "Authorization: Bearer [REDACTED] x"),
    ('Authorization: Custom "tok en" x', "Authorization: [REDACTED] x"),
    ("Authorization: Custom 'tok en', next=1", "Authorization: [REDACTED], next=1"),
    ('Authorization: Custom ""tok123 x', "Authorization: [REDACTED] x"),
])
def test_authorization_empty_or_quoted_credential(text, expected):
    assert _red(text) == expected


def test_authorization_findings_never_reversed():
    # 各種 Authorization 寫法組合：finding 一律 start <= end，遮完的文字不會重複原文
    import itertools
    keys = ["Authorization=", "authorization: ", "Proxy-Authorization=", '"Authorization": ']
    quotes = ["", '""', "''", '"', "'"]
    schemes = ["Bearer ", "Basic ", "Custom ", "ＢＥＡＲＥＲ　", ""]
    creds = ["tok123", '"tok en"', '""tok123', "'tok'", "ab:cd"]
    for k, q, sc, c in itertools.product(keys, quotes, schemes, creds):
        text = k + q + sc + c + " x=1"
        found = detect(text, CFG)
        assert all(f.start <= f.end for f in found), text
        out = _red(text)
        assert len(out) <= len(text) + 20, (text, out)


def test_many_authorization_fields_stay_linear():
    # 每個 Authorization 欄位都折一次整行全形會變平方級：數「實際折了幾次整行」，不量時間（忙碌的機器上不會誤判）
    from log_dlp.detector import _folded

    for n in (400, 4000):
        text = "authorization=Custom ab:cd " * n
        _folded.cache_clear()
        detect(text, CFG)
        info = _folded.cache_info()
        assert info.misses <= 2 and info.hits + info.misses >= n, (n, info)


# #5 × #6／#7：URL 片段裡的 Authorization（+ 當空白、空引號後緊接）
@pytest.mark.parametrize("text,secret", [
    ("q=Authorization:+Custom+tok12345+x", "tok12345"),
    ("h=Authorization:+ＢＥＡＲＥＲ+tok123+x", "tok123"),
    ("h=Authorization:+Bearer+tok123+x", "tok123"),
    ('h=Authorization:+Bearer+""tok123+x', "tok123"),
    ('q=Authorization=""Bearer+tok123+x', "tok123"),
    ("q=Authorization%3D%22%22Bearer%20tok123&x=1", "tok123"),
])
def test_authorization_in_url_fragments(text, secret):
    found = detect(text, CFG)
    assert all(f.start <= f.end for f in found)
    assert secret not in _red(text)


def test_keyword_type_skips_paused_names():
    off = frozenset({"password", "apikey"})
    assert keyword_type("password", off) is None and keyword_type("new_password", off) is None
    assert keyword_type("x-api-key", off) is None and keyword_type("apikey", off) is None
    assert keyword_type("pwd", off) == "password"


# ---- 使用者加的「是個資」提示詞指向四類以外的類型：只看欄位名稱，整個值照該類型的遮法 ----

def _hint_cfg(sensitive, extra=""):
    return parse_config(extra + f"context:\n  sensitive: {sensitive}\n", env={})


def _out(text, c):
    return redact(text, detect(text, c), c)[0]


@pytest.mark.parametrize("sens,text,expected", [
    ("{pin: password}", "pin=1234 ok", "pin=[REDACTED] ok"),         # 跟 password=1234 ok 的結果一樣
    ("{contact: email}", "contact=amy@example.com", "contact=a***@example.com"),
    ("{contact: email}", "contact=0912345678", "contact=[email]"),    # 長相不符合 → 退回 mask
    ("{host: ip}", "host=10.0.0.9", "host=10.0.0.9"),                 # IP 只記錄
])
def test_field_hint_uses_type_action(sens, text, expected):
    assert _out(text, _hint_cfg(sens)) == expected


def test_field_hint_finding_detector():
    c = _hint_cfg("{pin: password}")
    assert [(f.type, f.detector, f.action) for f in detect("pin=1234", c)] == [("password", "field_hint", "drop")]


def test_field_hint_custom_type():
    c = _hint_cfg("{emp: 員工編號}", "custom:\n  - {name: 員工編號, pattern: 'E[0-9]{6}', action: mask}\n")
    assert _out("emp=XYZ", c) == "emp=[員工編號]"


def test_field_hint_not_in_sentence():
    assert _out("pin 1234", _hint_cfg("{pin: password}")) == "pin 1234"


def test_field_hint_whole_name_only():
    assert _out("new_pin=1234", _hint_cfg("{pin: password}")) == "new_pin=1234"


def test_field_hint_follows_paused_type():
    c = _hint_cfg("{pin: password}", "builtin:\n  password: {action: drop, paused: true}\n")
    assert _out("pin=1234", c) == "pin=1234"


def test_field_hint_off_when_context_disabled():
    c = parse_config("context:\n  enabled: false\n  sensitive: {pin: password}\n", env={})
    assert _out("pin=1234", c) == "pin=1234"


def test_user_word_never_weakens_builtin():
    c = _hint_cfg("{user_password: email}")
    assert "amy" not in _out("user_password=amy@example.com", c)


def test_field_hint_record_key():
    c = _hint_cfg("{pin: password}")
    assert [(f.type, f.detector, f.start, f.end) for f in detect("1234", c, key="PIN")] == [
        ("password", "field_hint", 0, 4)]


def test_field_hint_url_encoded_key():
    c = _hint_cfg("{pin: password}")
    # 與內建欄位名稱 password%3D1234 的結果一樣：整段 key%3Dvalue 遮掉
    assert _out("GET /x?q=pin%3D1234 HTTP/1.1", c) == "GET /x?q=[REDACTED] HTTP/1.1"
    assert _out("GET /x?q=password%3D1234 HTTP/1.1", c) == "GET /x?q=[REDACTED] HTTP/1.1"


def test_field_hint_numeric_record_value():
    c = _hint_cfg("{pin: password}")
    assert "1234" not in str(process({"log": "x", "pin": 1234}, c).redacted_record)


def test_paused_builtin_keyword_not_detected():
    c = parse_config("context:\n  disable: [password]\n", env={})
    assert _out("new_password=hunter2", c) == "new_password=hunter2"


def test_paused_builtin_keyword_record_key():
    c = parse_config("context:\n  disable: [password]\n", env={})
    assert detect("hunter2", c, key="password") == []


def test_paused_builtin_keyword_url_encoded():
    c = parse_config("context:\n  disable: [password]\n", env={})
    assert _out("GET /x?q=password%3Dhunter2 HTTP/1.1", c) == "GET /x?q=password%3Dhunter2 HTTP/1.1"


def test_paused_builtin_keyword_numeric_record_value():
    c = parse_config("context:\n  disable: [password]\n", env={})
    assert process({"log": "x", "password": 1234}, c).redacted_record["password"] == 1234


# 中文、全形、德文開頭的欄位名稱：文字、JSON、句子中間都要認得（以前鍵名只認 ASCII 字母或底線開頭）
@pytest.mark.parametrize("word", ["密碼", "ＰＩＮ碼", "Ärzte"])
@pytest.mark.parametrize("form", ["{w}=1234 ok", '{{"{w}": "1234"}}', "user {w}: 1234", "{w}：1234", "{w}＝1234",
                                  "a=1, {w}=1234"])
def test_field_hint_non_ascii_leading_word(word, form):
    c = _hint_cfg(f"{{'{word}': password}}")
    assert "1234" not in _out(form.format(w=word), c)


def test_field_hint_non_ascii_word_matches_whole_name_only():
    # 使用者的詞只認整個名稱：中文沒有分隔，用戶密碼 是另一個欄位名稱
    c = _hint_cfg("{'密碼': password}")
    assert _out("用戶密碼=1234", c) == "用戶密碼=1234"


def test_full_width_separator_builtin_keyword():
    assert "hunter2" not in _out("password：hunter2", CFG)
    assert "hunter2" not in _out("token＝hunter2", CFG)


def test_builtin_chinese_hint_as_field_name():
    # 身分證 當欄位名稱：打錯也遮（以前只當句子提示，長相不符就放過）
    assert "A12345678" not in _out("身分證：A12345678", CFG)


def test_digit_leading_name_is_not_a_field():
    # 全形或半形數字開頭不是欄位名稱，時間 12:30 不會被當成鍵
    c = parse_config("allowlist:\n  fields: ['１２']\n", env={})
    assert _out("１２：A123456789", c) != "１２：A123456789"


def test_chinese_allow_field():
    c = parse_config("allowlist:\n  fields: [備註]\n", env={})
    assert _out("備註=A123456789", c) == "備註=A123456789"
    assert _out("其他=A123456789", c) != "其他=A123456789"


# 欄位名稱型提示詞含非 ASCII 大寫字母（全形英文、德文 Ü）：紀錄與 JSON 的鍵會整個轉小寫，詞也要一起轉
@pytest.mark.parametrize("word", ["pinＣＯＤＥ", "MÜNZE"])
def test_field_hint_non_ascii_uppercase_text(word):
    c = _hint_cfg(f"{{'{word}': password}}")
    assert "1234" not in _out(f"{word}=1234 ok", c)


@pytest.mark.parametrize("word", ["pinＣＯＤＥ", "MÜNZE"])
def test_field_hint_non_ascii_uppercase_json(word):
    c = _hint_cfg(f"{{'{word}': password}}")
    assert "1234" not in _out(f'{{"{word}": "1234"}}', c)


@pytest.mark.parametrize("word", ["ＰＩＮ碼", "Ärzte", "MÜNZE"])
@pytest.mark.parametrize("value", ["1234", 1234])
def test_field_hint_non_ascii_uppercase_record(word, value):
    c = _hint_cfg(f"{{'{word}': password}}")
    assert "1234" not in str(process({"log": "x", word: value}, c).redacted_record)


def test_field_hint_non_ascii_case_insensitive_key():
    # 詞寫小寫、紀錄裡寫大寫也算同一個欄位
    c = _hint_cfg("{'ｐｉｎ碼': password}")
    assert "1234" not in str(process({"log": "x", "ＰＩＮ碼": "1234"}, c).redacted_record)
