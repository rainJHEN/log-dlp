"""從例子推認號碼的規則，以及儲存前的規則檢查。只用標準函式庫。"""

from __future__ import annotations

import functools
import multiprocessing
import re
import time
from dataclasses import dataclass

_SEPARATORS = " -/._:"
_BOUND_BEFORE = "(?<![A-Za-z0-9])"
_BOUND_AFTER = "(?![A-Za-z0-9])"

# 種類 → (正規表示式字元類, 單位, 白話名稱)
_KINDS = {
    "digit": ("[0-9]", "位", "數字"),
    "upper": ("[A-Z]", "個", "大寫英文"),
    "lower": ("[a-z]", "個", "小寫英文"),
}

SLOW_PROBLEM = "這個規則太複雜，可能拖慢閘門"

# 效能檢查用的長字串，每個 100,000 字元。
# 數字、小寫、大寫與每個分隔符號都各有「整段同一字」與「最後接一個「!」」兩種：
# 規則結尾期待的字剛好是「!」時，前者仍能測出回溯過多。
PERF_SAMPLES: tuple[str, ...] = (
    "0123456789" * 10_000,
    "0" * 99_999 + "!",
    "0 1 2 3 4 5 6 7 8 9 " * 5_000,
    "0 " * 50_000,
    *(c * 100_000 for c in "aA" + _SEPARATORS),
    *(c * 99_999 + "!" for c in "aA" + _SEPARATORS),
    ("Aa0 -/._:" * 11_112)[:99_999] + "!",
)

_ORDINARY_TEXT = "訂單 A12-345 已於 2026/10/23 出貨，聯絡 amy@example.com 或 0912-345-678。"
_READY_TIMEOUT = 60.0  # 等子行程啟動（Windows spawn 約 1 秒，機器忙時可能更久）
_RUN_TIMEOUT = 2.0  # 子行程啟動後，等效能量測結果的上限


@dataclass(frozen=True)
class Inferred:
    pattern: str
    description: str


@dataclass(frozen=True)
class PatternCheck:
    ok: bool
    problems: tuple[str, ...]
    missed: tuple[str, ...]
    wrongly_matched: tuple[str, ...]


def _classify(ch: str) -> str | None:
    if "0" <= ch <= "9":
        return "digit"
    if "A" <= ch <= "Z":
        return "upper"
    if "a" <= ch <= "z":
        return "lower"
    if ch in _SEPARATORS:
        return "sep:" + ch
    return None


def infer(examples: list[str]) -> Inferred | None:
    """從例子推出簡單格式的規則；推不出來（長度不同、含全形或中文等）時回 None。"""
    if not examples or not examples[0]:
        return None
    length = len(examples[0])
    if any(len(ex) != length for ex in examples):
        return None
    classes: list[str] = []
    for i in range(length):
        kinds = {_classify(ex[i]) for ex in examples}
        if len(kinds) != 1 or None in kinds:
            return None
        classes.append(kinds.pop())
    if all(c.startswith("sep:") for c in classes):
        return None

    # 相鄰同類的位置合併成段落：[種類, 長度, 起點]
    runs: list[list] = []
    for i, cls in enumerate(classes):
        if runs and runs[-1][0] == cls:
            runs[-1][1] += 1
        else:
            runs.append([cls, 1, i])
    # 段落 → [kind, count, literal]；多個例子在整段都相同的英數字段落視為固定字
    segments: list[list] = []
    for cls, count, start in runs:
        texts = {ex[start : start + count] for ex in examples}
        if cls.startswith("sep:"):
            segments.append(["sep", count, examples[0][start : start + count]])
        elif len(examples) >= 2 and len(texts) == 1:
            segments.append(["fixed", count, texts.pop()])
        else:
            segments.append([cls, count, ""])

    pattern = _BOUND_BEFORE + "".join(_segment_pattern(s) for s in segments) + _BOUND_AFTER
    return Inferred(pattern=pattern, description=_describe(segments))


def _segment_pattern(seg: list) -> str:
    kind, count, lit = seg
    if kind in ("sep", "fixed"):
        return re.escape(lit)
    cls = _KINDS[kind][0]
    return cls if count == 1 else f"{cls}{{{count}}}"


def _segment_text(seg: list) -> str:
    kind, count, lit = seg
    if kind == "sep":
        return _sep_name(lit)
    if kind == "fixed":
        return f"「{lit}」"
    _, unit, name = _KINDS[kind]
    return f"{count} {unit}{name}"


def _sep_name(lit: str) -> str:
    return "空白" if set(lit) == {" "} else f"「{lit}」"


def _describe(segments: list[list]) -> str:
    groups = segments[0::2]
    seps = segments[1::2]
    if (
        len(groups) >= 2
        and len(segments) % 2 == 1
        and all(s[0] == "sep" for s in seps)
        and len({s[2] for s in seps}) == 1
        and len({(g[0], g[1]) for g in groups}) == 1
        and groups[0][0] in _KINDS
    ):
        kind, size, _ = groups[0]
        _, unit, name = _KINDS[kind]
        return f"{size * len(groups)} {unit}{name}，每 {size} {unit}用{_sep_name(seps[0][2])}隔開"
    if segments[0][0] == "fixed" and len(segments) > 1:
        rest = "、".join(_segment_text(s) for s in segments[1:])
        return f"開頭固定是「{segments[0][2]}」，後面 {rest}"
    return "、".join(_segment_text(s) for s in segments)


def check_pattern(
    pattern: str,
    examples: list[str],
    counter_examples: list[str],
    *,
    time_limit: float = 0.1,
) -> PatternCheck:
    """儲存前的檢查：能編譯、不吃空字串、不會太慢、例子都認得出、反例都不會被認出。

    與閘門一樣在文字中搜尋：反例裡只要有任何一段被認出就算誤認；
    例子要有一段認出的範圍蓋住號碼本身（第一個到最後一個英數字），只認出一部分不算。
    """
    problems = _basic_problems(pattern)
    if not problems and _too_slow(pattern, time_limit):
        problems.append(SLOW_PROBLEM)
    if problems:
        return PatternCheck(ok=False, problems=tuple(problems), missed=(), wrongly_matched=())

    rx = re.compile(pattern)
    missed = tuple(ex for ex in examples if not _recognised(rx, ex))
    wrongly = tuple(ex for ex in counter_examples if rx.search(ex) is not None)
    return PatternCheck(ok=not missed and not wrongly, problems=(), missed=missed, wrongly_matched=wrongly)


_ASCII_ALNUM = re.compile("[A-Za-z0-9]")


def _number_span(example: str) -> tuple[int, int]:
    """例子中號碼本身的範圍：第一個到最後一個英數字（沒有半形英數字時退而用任何文字字元，再沒有就整段）。"""
    idx = [m.start() for m in _ASCII_ALNUM.finditer(example)]
    if not idx:
        idx = [i for i, ch in enumerate(example) if ch.isalnum()]
    if not idx:
        return 0, len(example)
    return idx[0], idx[-1] + 1


def _recognised(rx: re.Pattern, example: str) -> bool:
    start, end = _number_span(example)
    return any(m.start() <= start and m.end() >= end for m in rx.finditer(example))


def _basic_problems(pattern: str) -> list[str]:
    if not pattern:
        return ["規則是空的，請先填寫規則。"]
    try:
        rx = re.compile(pattern)
    except (re.error, OverflowError, RecursionError, ValueError):
        return ["規則的寫法有誤，無法使用，請檢查後再試。"]
    if rx.fullmatch("") is not None or any(m.start() == m.end() for m in rx.finditer(_ORDINARY_TEXT)):
        return ["這個規則連「什麼都沒有」也算符合，會認錯地方，請改得更明確。"]
    return []


def _perf_child(pattern: str, conn) -> None:
    """子行程：對每個長字串跑 finditer，回報最慢一筆的秒數。"""
    conn.send("ready")
    rx = re.compile(pattern)
    worst = 0.0
    for sample in PERF_SAMPLES:
        start = time.perf_counter()
        for _ in rx.finditer(sample):
            pass
        worst = max(worst, time.perf_counter() - start)
    conn.send(worst)
    conn.close()


class _Undecided(Exception):
    """子行程沒能開始量（啟動逾時、中途結束）。"""


def _too_slow(pattern: str, time_limit: float) -> bool:
    """規則會不會太慢。量得出秒數的結果依 (規則, 時間上限) 記下來，同一個規則反覆試跑不必每次開子行程；
    子行程沒能開始量時當作太慢，但不記下來（可能只是機器一時太忙）。"""
    try:
        return _measured_too_slow(pattern, time_limit)
    except _Undecided:
        return True


@functools.lru_cache(maxsize=256)
def _measured_too_slow(pattern: str, time_limit: float) -> bool:
    ctx = multiprocessing.get_context("spawn")
    recv, send = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_perf_child, args=(pattern, send), daemon=True)
    proc.start()
    send.close()
    try:
        if not recv.poll(_READY_TIMEOUT) or recv.recv() != "ready":
            raise _Undecided
        if not recv.poll(_RUN_TIMEOUT):
            return True  # 啟動了卻跑不完：確定太慢
        return recv.recv() > time_limit
    except (EOFError, OSError):
        raise _Undecided from None
    finally:
        if proc.is_alive():
            proc.terminate()
        proc.join()
        recv.close()
