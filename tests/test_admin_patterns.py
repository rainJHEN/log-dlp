import re

import pytest

from log_dlp.admin.patterns import PERF_SAMPLES, check_pattern, infer

BOUND_BEFORE = "(?<![A-Za-z0-9])"
BOUND_AFTER = "(?![A-Za-z0-9])"


def test_infer_nhi():
    got = infer(["0000 1234 5678"])
    assert got is not None
    assert got.description == "12 位數字，每 4 位用空白隔開"
    m = re.search(got.pattern, "健保卡 1111 2222 3333 結束")
    assert m is not None and m.group() == "1111 2222 3333"
    assert re.search(got.pattern, "11112 2222 3333") is None
    assert re.search(got.pattern, "1111 2222 33334") is None


def test_infer_letters_dash_digits():
    got = infer(["AB-12345678"])
    assert got is not None
    assert got.description == "2 個大寫英文、「-」、8 位數字"
    assert re.fullmatch(got.pattern, "XY-87654321")
    assert not re.fullmatch(got.pattern, "xy-87654321")


def test_infer_fixed_prefix():
    got = infer(["P2026001234", "P2025009876"])
    assert got is not None
    assert got.description == "開頭固定是「P」，後面 10 位數字"
    assert re.fullmatch(got.pattern, "P1999000001")
    assert re.search(got.pattern, "Q2026001234") is None


def test_infer_single_example_has_no_fixed_chars():
    got = infer(["P2026001234"])
    assert got is not None
    assert re.fullmatch(got.pattern, "Q2026001234")


@pytest.mark.parametrize(
    "examples",
    [
        ["12345", "123456"],
        ["A1", "11"],
        ["０９１２ ３４５ ６７８"],
        ["病歷A12"],
        ["AB\U0001F600"],
        [""],
        [],
    ],
    ids=["length", "kind", "fullwidth", "chinese", "emoji", "empty-string", "empty-list"],
)
def test_infer_rejects(examples):
    assert infer(examples) is None


def test_infer_rejects_mismatched_separator():
    assert infer(["1234-5678", "1234/5678"]) is None


@pytest.mark.parametrize("example", ["0000 1234 5678", "AB-12345678", "ab12", "x/1.2_3:4"])
def test_infer_ascii_only(example):
    got = infer([example])
    assert got is not None
    bs = chr(92)
    assert bs + "d" not in got.pattern
    assert bs + "w" not in got.pattern
    assert got.pattern.startswith(BOUND_BEFORE)
    assert got.pattern.endswith(BOUND_AFTER)
    assert re.fullmatch(got.pattern, example)
    assert re.search(got.pattern, "Z" + example) is None
    assert re.search(got.pattern, example + "9") is None


def test_infer_uses_ascii_classes():
    got = infer(["Ab1"])
    assert got is not None
    assert "[A-Z]" in got.pattern and "[a-z]" in got.pattern and "[0-9]" in got.pattern
    assert got.description == "1 個大寫英文、1 個小寫英文、1 位數字"
    assert re.search(got.pattern, "Ａb1") is None  # 全形不算


def test_check_ok_and_failures():
    nhi = infer(["0000 1234 5678"]).pattern
    res = check_pattern(nhi, ["1111 2222 3333"], ["2026-1022-0912"])
    assert res.ok is True
    assert res.problems == () and res.missed == () and res.wrongly_matched == ()

    res = check_pattern(nhi, ["1111 2222 3333"], ["1111 2222 3333"])
    assert res.ok is False
    assert res.wrongly_matched == ("1111 2222 3333",)
    assert res.missed == ()


def test_check_counter_example_partly_matched_is_wrong():
    # 閘門用 finditer 掃 log，反例裡只要有一段被認出就會被遮
    nhi = infer(["0000 1234 5678"]).pattern
    res = check_pattern(nhi, ["1111 2222 3333"], ["2026 1022 0912 35"])
    assert res.ok is False
    assert "2026 1022 0912 35" in res.wrongly_matched


def test_check_partial_match_is_not_recognised():
    # 只認出號碼的一部分，剩下的會外洩，不能算認出
    res = check_pattern("[0-9]{4} [0-9]{4}(?![0-9])", ["0000 1234 5678"], [])
    assert res.ok is False
    assert "0000 1234 5678" in res.missed


def test_check_context_pattern_recognises_example():
    res = check_pattern("(?<=保單 )P[0-9]{10}", ["保單 P2026001234"], ["P2026001234"])
    assert res.ok is True
    assert res.missed == () and res.wrongly_matched == ()


def test_check_reports_missed_examples():
    nhi = infer(["0000 1234 5678"]).pattern
    res = check_pattern(nhi, ["1111 2222 3333", "1111-2222-3333"], [])
    assert res.ok is False
    assert res.missed == ("1111-2222-3333",)


@pytest.mark.parametrize(
    "pattern",
    ["([", "", "a*", "(a+)+$"],
    ids=["uncompilable", "empty", "matches-empty", "slow"],
)
def test_check_rejects_bad_patterns(pattern):
    res = check_pattern(pattern, ["aaa"], [])
    assert res.ok is False
    assert res.problems
    assert all(isinstance(p, str) and p for p in res.problems)
    if pattern == "(a+)+$":
        assert "這個規則太複雜，可能拖慢閘門" in res.problems


def test_check_rejects_empty_match_on_ordinary_text():
    # fullmatch("") 不中，但在一般文字中會找到空的結果
    res = check_pattern("(?<= )|[0-9]+", ["123"], [])
    assert res.ok is False
    assert res.problems


@pytest.mark.parametrize(
    "pattern",
    ["([A-Z]+)+!", "(-+-+)+x", "( +)+x", "([/._:]+)+x", "([A-Za-z0-9 -]+)+#", "(:+)+!", "([0-9]+)+!"],
    ids=["upper", "dash", "space", "other-separators", "mixed", "colon-ends-with-bang", "digits-ends-with-bang"],
)
def test_check_rejects_slow_patterns_over_other_classes(pattern):
    res = check_pattern(pattern, [], [])
    assert res.ok is False
    assert "這個規則太複雜，可能拖慢閘門" in res.problems


@pytest.mark.parametrize(
    "pattern, example",
    [
        (infer(["0000 1234 5678"]).pattern, "1111 2222 3333"),
        (infer(["AB-12345678"]).pattern, "XY-87654321"),
        (infer(["P2026001234", "P2025009876"]).pattern, "P1999000001"),
        (infer(["x/1.2_3:4"]).pattern, "y/9.8_7:6"),
        ("(?<=保單 )P[0-9]{10}", "保單 P2026001234"),
        ("(?<![A-Za-z0-9])[A-Za-z][12][0-9]{8}(?![A-Za-z0-9])", "A123456789"),
        ("(?<![0-9])09[0-9]{2}-?[0-9]{3}-?[0-9]{3}(?![0-9])", "0912-345-678"),
    ],
    ids=["nhi", "letters-dash", "fixed-prefix", "separators", "context", "tw-id", "phone"],
)
def test_check_legit_patterns_pass(pattern, example):
    res = check_pattern(pattern, [example], [])
    assert res.ok is True, res


def test_check_builtin_patterns_are_not_slow():
    from log_dlp.detector.builtin import PATTERNS

    slow = [name for name, rx in PATTERNS.items() if not check_pattern(rx.pattern, [], []).ok]
    assert slow == []


def test_perf_samples():
    assert all(len(s) == 100_000 for s in PERF_SAMPLES)
    for s in (
        "0123456789" * 10_000,
        "a" * 99_999 + "!",
        "0 " * 50_000,
        "0" * 99_999 + "!",
        # 每一類都有「整段同一字」與「最後接一個不同字」兩種，結尾字被規則期待時前者仍能測出
        *(c * 100_000 for c in "aA -/._:"),
        *(c * 99_999 + "!" for c in "aA -/._:"),
    ):
        assert s in PERF_SAMPLES
    mixed = [s for s in PERF_SAMPLES if s.endswith("!") and {"A", "a", "0", "-", " "} <= set(s)]
    assert mixed


def test_package_boundaries():
    import subprocess
    import sys

    # import log_dlp 不載入 admin；patterns 只用標準函式庫（不額外載入 fastapi／ruamel／yaml）
    code = (
        "import sys, log_dlp; loaded = 'log_dlp.admin' in sys.modules; before = set(sys.modules); "
        "import log_dlp.admin.patterns; new = set(sys.modules) - before; "
        "print(loaded, sorted(m for m in new if m.split('.')[0] in ('fastapi', 'ruamel', 'yaml')))"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert out.strip() == "False []"


def test_speed_check_is_cached(monkeypatch):
    # 同一個規則、同一個時間上限再檢查一次，不再開子行程
    import multiprocessing

    from log_dlp.admin import patterns

    spawned = []
    real = multiprocessing.get_context

    class Counting:
        def __init__(self, ctx): self.ctx = ctx
        def Pipe(self, *a, **k): return self.ctx.Pipe(*a, **k)
        def Process(self, *a, **k):
            spawned.append(1)
            return self.ctx.Process(*a, **k)

    monkeypatch.setattr(patterns.multiprocessing, "get_context", lambda kind: Counting(real(kind)))
    pattern = "(?<![0-9])7[0-9]{3}-cache-test(?![0-9])"
    assert check_pattern(pattern, [], []).ok is True
    assert check_pattern(pattern, [], []).ok is True
    assert len(spawned) == 1
    check_pattern(pattern, [], [], time_limit=0.2)
    assert len(spawned) == 2


def test_speed_check_does_not_cache_undecided(monkeypatch):
    # 子行程沒回應（機器太忙）的「太慢」不記下來，下次重新量
    from log_dlp.admin import patterns

    monkeypatch.setattr(patterns, "_READY_TIMEOUT", 0.0)
    pattern = "(?<![0-9])8[0-9]{3}-undecided-test(?![0-9])"
    assert check_pattern(pattern, [], []).ok is False
    monkeypatch.setattr(patterns, "_READY_TIMEOUT", 60.0)
    assert check_pattern(pattern, [], []).ok is True
