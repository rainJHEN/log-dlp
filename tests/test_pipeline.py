import json
import time
from datetime import datetime, timezone

import pytest

from log_dlp.config import default_config
from log_dlp.pipeline import error_record, process

CFG = default_config(env={})
NOW = lambda: datetime(2026, 10, 19, 8, 0, tzinfo=timezone.utc)


def test_redacts_log_and_nested_fields():
    rec = {"date": 1.5, "container_name": "/victim-app",
           "log": "新用戶: {'id_no': 'T261093159', 'password': 'U51Br4Z3@Q'}",
           "headers": {"authorization": "Bearer sk_test_Fk3vQ9mZ2xLp8RtY6wNc4Hb1"}, "tags": ["0909-937-266"]}
    res = process(rec, CFG, now=NOW)
    dumped = json.dumps(res.redacted_record, ensure_ascii=False)
    for secret in ("T261093159", "U51Br4Z3@Q", "sk_test_Fk3vQ9mZ2xLp8RtY6wNc4Hb1", "0909-937-266"):
        assert secret not in dumped
    assert {f["path"] for f in res.findings} == {"log", "headers.authorization", "tags.0"}
    assert res.redacted_record["dlp"]["processed_at"] == "2026-10-19T08:00:00Z"
    assert res.redacted_record["dlp"]["config_version"] == "default" and res.archive_record is None


def test_sensitive_key_any_type_and_subtree():
    res = process({"cvv": 608, "password": True, "secret": {"a": "x", "b": [1, 2]},
                   "amount": 6800, "ok": False, "note": None, "pwd": None}, CFG, now=NOW)
    r = res.redacted_record
    assert r["cvv"] == r["password"] == r["secret"] == "[REDACTED]"
    assert r["amount"] == 6800 and r["ok"] is False and r["note"] is None and r["pwd"] is None


def test_allow_field_subtree_untouched():
    rec = {"trace_id": {"x": "A123456789"}}
    assert process(rec, CFG, now=NOW).redacted_record["trace_id"] == {"x": "A123456789"}


def test_record_without_message_key_still_scanned():
    assert "A123456789" not in process({"message": "id A123456789"}, CFG, now=NOW).redacted_record["message"]


def test_input_not_mutated():
    rec = {"log": "id A123456789"}
    process(rec, CFG, now=NOW)
    assert rec == {"log": "id A123456789"}


def test_error_record_keeps_only_metadata():
    rec = {"date": 1.5, "container_name": "/victim-app", "log": "A123456789", "x": "A123456789"}
    out = error_record(rec, ValueError("A123456789"), CFG)
    assert "A123456789" not in json.dumps(out)
    assert out["log"] == "[DLP_ERROR]" and out["dlp"]["error"] == "ValueError" and out["date"] == 1.5


def test_library_quickstart():
    from log_dlp import default_config, process
    out = process({"log": "手機 0912-345-678"}, default_config(env={})).redacted_record["log"]
    assert out == "手機 09**-***-678"


def test_findings_shape_and_positions_in_redacted_field():
    # 不用 phone 鍵：phone 是「是個資」欄位名稱，整個值會遮成 [phone]
    res = process({"user": {"contact": "call 0909-937-266"}}, CFG, now=NOW)
    (f,) = res.findings
    assert set(f) == {"path", "type", "detector", "action", "start", "end"}
    assert f["path"] == "user.contact" and f["type"] == "phone"
    assert res.redacted_record["user"]["contact"][f["start"]:f["end"]] == "09**-***-266"
    assert res.redacted_record["dlp"]["findings"] == res.findings


def test_sensitive_key_list_items_and_nested_input_not_mutated():
    rec = {"password": ["a", "b"], "nested": {"cvv": 123}}
    res = process(rec, CFG, now=NOW)
    assert res.redacted_record["password"] == "[REDACTED]"
    assert res.redacted_record["nested"]["cvv"] == "[REDACTED]"
    assert rec == {"password": ["a", "b"], "nested": {"cvv": 123}}


def test_string_list_under_sensitive_key_uses_index_path():
    res = process({"items": [{"pwd": "U51Br4Z3@Q"}]}, CFG, now=NOW)
    assert res.redacted_record["items"][0]["pwd"] == "[REDACTED]"
    assert {f["path"] for f in res.findings} == {"items.0.pwd"}


def test_off_keyword_type_not_sensitive():
    cfg = default_config(env={})
    from dataclasses import replace
    cfg = replace(cfg, builtin={**cfg.builtin, "cvv": "off"})
    assert process({"cvv": 608}, cfg, now=NOW).redacted_record["cvv"] == 608


def test_pii_dict_key_redacted():
    res = process({"users": {"A123456789": "x"}}, CFG, now=NOW)
    assert "A123456789" not in json.dumps(res.redacted_record)


def test_pii_dict_key_redacted_in_record_and_paths():
    res = process({"emails": {"alice@example.com": {"pwd": "s"}}}, CFG, now=NOW)
    assert "alice@example.com" not in json.dumps(res.redacted_record, ensure_ascii=False)
    assert res.findings and all("alice@example.com" not in f["path"] for f in res.findings)
    (inner,) = res.redacted_record["emails"].values()
    assert inner == {"pwd": "[REDACTED]"}


def test_colliding_redacted_keys_both_survive():
    res = process({"A123456789": 1, "B223456782": 2}, CFG, now=NOW)
    body = {k: v for k, v in res.redacted_record.items() if k != "dlp"}
    assert sorted(body.values()) == [1, 2] and len(body) == 2
    assert "A123456789" not in json.dumps(body) and "B223456782" not in json.dumps(body)


def test_error_record_without_metadata_fields():
    out = error_record({"log": "x"}, KeyError("x"), CFG)
    assert out == {"log": "[DLP_ERROR]", "dlp": {"error": "KeyError", "config_version": "default"}}


def test_error_record_drops_sensitive_or_nested_metadata():
    rec = {"log": "x", "date": {"v": "A123456789"}, "container_name": "A123456789", "container_id": "abc123"}
    out = error_record(rec, ValueError(), CFG)
    assert "A123456789" not in json.dumps(out)
    assert "date" not in out and "container_name" not in out and out["container_id"] == "abc123"


def test_error_record_drops_long_or_list_metadata():
    out = error_record({"container_name": "a" * 257, "container_id": ["x"], "date": 1.5}, ValueError(), CFG)
    assert "container_name" not in out and "container_id" not in out and out["date"] == 1.5


@pytest.mark.parametrize("text", ["a" * 50_000, "1" * 50_000, "1.1." * 12_500, "%41" * 16_667, "eyJ" * 16_667,
                                  "中eyJ" * 12_500, "eyJa." * 10_000],
                         ids=["letters", "digits", "dotted", "pct", "jwt-prefix", "cjk-jwt-prefix", "jwt-dots"])
@pytest.mark.parametrize("as_key", [False, True], ids=["value", "key"])
def test_long_run_is_not_quadratic(text, as_key):
    rec = {text: "x"} if as_key else {"log": text}
    t0 = time.perf_counter()
    process(rec, CFG, now=NOW)
    assert time.perf_counter() - t0 < 2


def test_result_field_named_per_spec_with_readonly_alias():
    res = process({"log": "A123456789"}, CFG, now=NOW)
    assert "A123456789" not in res.redacted_record["log"]
    assert res.record is res.redacted_record
    with pytest.raises(AttributeError):
        res.record = {}


class Opaque:
    def __str__(self): return "身分證 A123456789"


def test_non_json_types_are_scanned():
    rec = {"args": ("A123456789", "0912-345-678"), "tags": {"0912-345-678"}, "raw": b"id A123456789",
           "obj": Opaque(), "secret": {"a": b"x"}, "n": None, "b": True, "i": 7, "f": 1.5}
    res = process(rec, CFG, now=NOW)
    r = res.redacted_record
    assert "A123456789" not in str(r) and "0912-345-678" not in str(r)
    assert isinstance(r["args"], list) and isinstance(r["tags"], list) and isinstance(r["raw"], str)
    assert r["obj"] == "身分證 [tw_id]" and r["secret"] == "[REDACTED]"
    assert (r["n"], r["b"], r["i"], r["f"]) == (None, True, 7, 1.5)
    assert {"args.0", "args.1", "tags.0", "raw", "obj"} <= {f["path"] for f in res.findings}


def test_authorization_header_keeps_scheme():
    res = process({"headers": {"authorization": "Bearer d9Fq2Lx7Rb4Tz8Wm1Kc6Np3Hs5Vy0Ga"}}, CFG, now=NOW)
    assert res.redacted_record["headers"]["authorization"] == "Bearer [REDACTED]"



# Fluent Bit 中繼資料：格式確定的 container_id／container_name 不掃描，其他照掃（fail-closed）
_CID = "3f9a" + "4111111111111111" + "c0de" * 11  # 64 個小寫十六進位，中間有一段通過 Luhn 的 16 位數字


def test_real_container_metadata_passes_through_unscanned():
    assert len(_CID) == 64
    rec = {"container_id": _CID, "container_name": "/victim-app_1.web-2", "log": "ok"}
    res = process(rec, CFG, now=NOW)
    assert res.redacted_record["container_id"] == _CID
    assert res.redacted_record["container_name"] == "/victim-app_1.web-2"
    assert res.findings == []


@pytest.mark.parametrize("cid", [
    "A123456789-" + "0" * 53,         # 含大寫與連字號：不是 64 位小寫十六進位
    _CID[:63],                          # 少一位
    _CID + "0",                         # 多一位
    "id A123456789",
])
def test_container_id_not_64_hex_still_scanned(cid):
    res = process({"container_id": cid, "log": "ok"}, CFG, now=NOW)
    assert any(f["path"] == "container_id" for f in res.findings)


@pytest.mark.parametrize("name", ["/客服 A123456789", "victim A123456789", "/A123456789 x"])
def test_container_name_not_docker_shape_still_scanned(name):
    res = process({"container_name": name, "log": "ok"}, CFG, now=NOW)
    assert "A123456789" not in res.redacted_record["container_name"]


def test_nested_container_id_still_scanned():
    res = process({"meta": {"container_id": _CID}}, CFG, now=NOW)
    assert res.redacted_record["meta"]["container_id"] != _CID


def test_large_int_values_are_scanned():
    # 整數裡的卡號：值改成 null（不改 JSON 型別，ES 的 long 欄位才不會拒收整筆），finding 照常記錄路徑
    res = process({"x": 4111111111111111, "items": [{"n": 5555555555554444}]}, CFG, now=NOW)
    r = res.redacted_record
    assert r["x"] is None and r["items"][0]["n"] is None
    assert {(f["path"], f["type"]) for f in res.findings} == {("x", "card_number"), ("items.0.n", "card_number")}


def _luhn_fix(prefix: str) -> int:
    from log_dlp.detector.checksum import luhn_valid
    return next(int(prefix + str(d)) for d in range(10) if luhn_valid(prefix + str(d)))


def test_int_only_card_shaped_values_are_masked():
    # 只有 13–19 位、開頭 2–6、Luhn 通過的整數才當成卡號；毫秒時間戳、雪花 ID（開頭 1/7/8/9）不動
    import random
    rng = random.Random(7)
    keep = [1792845942123, 12345678, 10000004, 886912345678, 912345678]
    for lead in "1789":
        for n in (13, 16, 19):
            keep.extend(_luhn_fix(lead + "".join(rng.choice("0123456789") for _ in range(n - 2)))
                        for _ in range(20))
    keep.append(_luhn_fix("4" + "1" * 10))      # 12 位
    keep.append(_luhn_fix("4" + "1" * 18))      # 20 位
    keep.append(4111111111111112)               # Luhn 不過
    rec = {f"k{i}": v for i, v in enumerate(keep)}
    res = process(rec, CFG, now=NOW)
    r = res.redacted_record
    assert all(r[k] == v and type(r[k]) is int for k, v in rec.items())
    assert res.findings == []


def test_int_twitter_epoch_snowflakes_not_masked():
    # Twitter 紀元的雪花 ID（2026 年前後為 19 位、開頭 2x）：開頭 2 只在 Mastercard 2221–2720 的 16 位才算卡號
    import random
    rng = random.Random(2026)
    twepoch = 1288834974657
    lo, hi = 1767225600000, 1830297600000  # 2026-01-01 ~ 2028-01-01（UTC 毫秒）
    rec = {f"id{i}": ((rng.randrange(lo, hi) - twepoch) << 22) | rng.randrange(1 << 22) for i in range(3000)}
    assert all(len(str(v)) == 19 and str(v)[0] == "2" for v in rec.values())
    res = process(rec, CFG, now=NOW)
    assert res.findings == [] and all(res.redacted_record[k] == v for k, v in rec.items())


@pytest.mark.parametrize("card", [
    4222222222222, 4111111111111111, 4111111111111111003,      # Visa 13／16／19
    5555555555554444, 2223000048400011,                        # Mastercard 51–55、2221–2720
    378282246310005, 371449635398431,                          # Amex 15
    6011111111111117,                                          # Discover
    3530111333300000,                                          # JCB
    6200000000000005,                                          # UnionPay
    30569309025904,                                            # Diners 14
])
def test_int_real_brand_cards_are_nulled(card):
    res = process({"v": card}, CFG, now=NOW)
    assert res.redacted_record["v"] is None and [f["type"] for f in res.findings] == ["card_number"]


@pytest.mark.parametrize("prefix,length", [
    ("21", 19), ("2221", 19), ("51", 19), ("37", 16), ("4", 15), ("30", 16), ("2721", 16), ("56", 16),
])
def test_int_luhn_valid_but_wrong_brand_shape_kept(prefix, length):
    value = _luhn_fix(prefix + "3" * (length - len(prefix) - 1))
    res = process({"v": value}, CFG, now=NOW)
    assert res.redacted_record["v"] == value and res.findings == []


def test_int_card_findings_are_card_only():
    # 整數只套用卡號規則：同一個數字不會因為其他類型（統編、電話…）多出 finding
    res = process({"a": 4111111111111111}, CFG, now=NOW)
    assert [f["type"] for f in res.findings] == ["card_number"]


def _long_mapping_ok(src, out) -> bool:
    """模擬 ES 的 long mapping：輸入是整數的地方，輸出只能是整數或 null。"""
    if isinstance(src, dict):
        return all(_long_mapping_ok(v, out.get(k)) for k, v in src.items() if k in out)
    if isinstance(src, list):
        return all(_long_mapping_ok(a, b) for a, b in zip(src, out))
    if isinstance(src, int) and not isinstance(src, bool):
        return out is None or (isinstance(out, int) and not isinstance(out, bool))
    return True


def test_int_fields_keep_long_mapping_through_pipeline():
    import random
    rng = random.Random(11)
    for _ in range(300):
        rec = {"ts": rng.randrange(10**12, 2 * 10**12), "id": rng.randrange(10**18, 10**19),
               "amount": rng.randrange(0, 10**9), "card": _luhn_fix("4" + str(rng.randrange(10**13, 10**14))),
               "nested": {"n": [_luhn_fix("5" + str(rng.randrange(10**13, 10**14))), rng.randrange(10**15)]}}
        out = process(rec, CFG, now=NOW).redacted_record
        assert _long_mapping_ok(rec, out), (rec, out)
        assert "card" in out and out["card"] is None


def test_large_int_respects_not_sensitive_key_and_allow_field():
    r = process({"order_id": 4111111111111111, "trace_id": 4111111111111111}, CFG, now=NOW).redacted_record
    assert r["order_id"] == 4111111111111111 and r["trace_id"] == 4111111111111111


def test_ints_without_hits_keep_type():
    r = process({"a": 6800, "b": 12345678, "c": -41111111, "ok": True, "f": 4111111111111111.0}, CFG,
                now=NOW).redacted_record
    assert r["a"] == 6800 and r["b"] == 12345678 and r["c"] == -41111111 and r["ok"] is True
    assert type(r["a"]) is int and type(r["b"]) is int and type(r["c"]) is int
    assert r["f"] == 4111111111111111.0  # 浮點數不掃描（本輪範圍外）
