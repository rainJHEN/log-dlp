"""身分證、居留證、信用卡（Luhn）、統一編號的檢查碼驗算，以及卡號與其後數字的分離。

全部為純函式；輸入格式不合一律回 False／None，不丟例外。
"""
import re
import string
import unicodedata

# 與 synth/tw_id.py 的對照表相同（並非依字母順序），套件不得 import synth
LETTER_CODES = {
    "A": 10, "B": 11, "C": 12, "D": 13, "E": 14, "F": 15, "G": 16, "H": 17,
    "I": 34, "J": 18, "K": 19, "L": 20, "M": 21, "N": 22, "O": 35, "P": 23,
    "Q": 24, "R": 25, "S": 26, "T": 27, "U": 28, "V": 29, "W": 32, "X": 30,
    "Y": 31, "Z": 33,
}
_ID_WEIGHTS = (8, 7, 6, 5, 4, 3, 2, 1)
_UBN_WEIGHTS = (1, 2, 1, 2, 1, 2, 4, 1)
_RUN = re.compile(r"[ \-]*\d[\d \-]*")  # 只含數字與分隔符
_DIGITS = re.compile(r"\d+")
_CARD_MIN, _CARD_MAX = 13, 19


def _decimal(c: str) -> int | None:
    # 正則的 \d 會命中全形等 Unicode 十進位數字，驗算前一律換成數值；上標等非十進位字元回 None
    return unicodedata.decimal(c, None) if len(c) == 1 else None


def _ascii_digits(s: str) -> str | None:
    """把 Unicode 十進位數字正規化為 ASCII；空字串或含非數字字元回 None。"""
    if not s:
        return None
    out = []
    for c in s:
        d = _decimal(c)
        if d is None:
            return None
        out.append(str(d))
    return "".join(out)


def _letter_code(c: str) -> int | None:
    # 先確認是 ASCII 字母再轉大寫，避免 "ı".upper() == "I" 這類例外
    if c not in string.ascii_letters:
        return None
    return LETTER_CODES[c.upper()]


def _id_sum_ok(code: int, digits: str) -> bool:
    """digits 為字母後的 9 位數字（含檢查碼）。"""
    total = code // 10 + (code % 10) * 9
    total += sum(int(d) * w for d, w in zip(digits, _ID_WEIGHTS))
    return (total + int(digits[8])) % 10 == 0


def valid_tw_id(value: str) -> bool:
    """身分證與新式居留證（第 2 碼為 1/2/8/9）。"""
    if not isinstance(value, str) or len(value) != 10:
        return False
    code = _letter_code(value[0])
    digits = _ascii_digits(value[1:])
    if code is None or digits is None or digits[0] not in "1289":
        return False
    return _id_sum_ok(code, digits)


def valid_old_arc(value: str) -> bool:
    """舊式居留證：第 2 碼為 A–D，取其代碼個位數作為該位數字。"""
    if not isinstance(value, str) or len(value) != 10:
        return False
    code = _letter_code(value[0])
    digits = _ascii_digits(value[2:])
    if code is None or value[1] not in "ABCDabcd" or digits is None:
        return False
    second = LETTER_CODES[value[1].upper()] % 10
    return _id_sum_ok(code, str(second) + digits)


def luhn_valid(digits: str) -> bool:
    if not isinstance(digits, str):
        return False
    digits = _ascii_digits(digits)
    if digits is None:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def valid_ubn(digits: str) -> bool:
    """統一編號（財政部 2023 年起規則：S 可被 5 整除；第 7 碼為 7 時 S 或 S+1 可被 5 整除）。"""
    if not isinstance(digits, str) or len(digits) != 8:
        return False
    digits = _ascii_digits(digits)
    if digits is None:
        return False
    s = 0
    for d, w in zip(digits, _UBN_WEIGHTS):
        p = int(d) * w
        s += p // 10 + p % 10
    if s % 5 == 0:
        return True
    return digits[6] == "7" and (s + 1) % 5 == 0


def _digit_groups(text: str, start: int, end: int) -> list[tuple[int, int, str]] | None:
    """依分隔符切成數字群組：(絕對起點, 絕對終點, 正規化為 ASCII 的數字)；有其他字元回 None。"""
    if not isinstance(text, str) or not (0 <= start < end <= len(text)):
        return None
    if _RUN.fullmatch(text, start, end) is None:
        return None
    groups: list[tuple[int, int, str]] = []
    for m in _DIGITS.finditer(text, start, end):
        digits = m.group() if m.group().isascii() else _ascii_digits(m.group())
        if digits is None:
            return None
        groups.append((m.start(), m.end(), digits))
    return groups


# 分段寫的卡號：每段 4 碼、最後一段 1～4 碼（4-4-4-4、4-4-4-4-3），或美國運通 4-6-5、大來卡 4-6-4。
# 兩個 8 位數編號接在一起（11112222 33334444）約一成碰巧通過 Luhn，分段不像卡號就不算（9-4）
_CARD_LAYOUTS = ((4, 6, 5), (4, 6, 4))


def _card_layout(sizes: list[int]) -> bool:
    if len(sizes) == 1:
        return True
    return tuple(sizes) in _CARD_LAYOUTS or (all(n == 4 for n in sizes[:-1]) and sizes[-1] <= 4)


def card_spans(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """在 text[start:end] 這串以單一空白／- 相連的數字中，找出所有卡號候選範圍。

    候選＝起點與終點都在群組邊界、13–19 位、通過 Luhn、分段像卡號（_card_layout）的子字串。互相重疊的候選合併成聯集
    （偏向多遮，與 redact 合併的結果相同），只回傳互不重疊的範圍（依起點排序）。
    """
    groups = _digit_groups(text, start, end)
    if groups is None:
        return []
    # 攤平成數字序列；依左起索引奇偶分別累計「加倍後」與「不加倍」的前綴和，任一子字串的 Luhn 可 O(1) 算出
    bounds: list[tuple[int, int]] = []
    doubled = ([0], [0])
    plain = ([0], [0])
    n = 0
    for _, _, digits in groups:
        bounds.append((n, n + len(digits)))
        for ch in digits:
            d = int(ch)
            p = n % 2
            doubled[p].append(doubled[p][-1] + (d * 2 - 9 if d > 4 else d * 2))
            plain[p].append(plain[p][-1] + d)
            doubled[1 - p].append(doubled[1 - p][-1])
            plain[1 - p].append(plain[1 - p][-1])
            n += 1

    def luhn_ok(i: int, j: int) -> bool:
        q = (j - 1) % 2  # 最右一位不加倍，與它奇偶相同者都不加倍
        return (plain[q][j] - plain[q][i] + doubled[1 - q][j] - doubled[1 - q][i]) % 10 == 0

    sizes = [len(d) for _, _, d in groups]
    spans: list[tuple[int, int]] = []
    hi = 0  # 從第 a 組起算、不超過 19 位的最遠終點組
    for a, (i, _) in enumerate(bounds):
        hi = max(hi, a)
        while hi + 1 < len(bounds) and bounds[hi + 1][1] - i <= _CARD_MAX:
            hi += 1
        if spans and groups[hi][1] <= spans[-1][1]:
            continue  # 從 a 起的候選都落在目前的聯集內
        for b in range(hi, a - 1, -1):  # 由遠而近，取終點最遠的候選
            j = bounds[b][1]
            if j - i < _CARD_MIN:
                break
            if j - i <= _CARD_MAX and luhn_ok(i, j) and _card_layout(sizes[a:b + 1]):
                s, e = groups[a][0], groups[b][1]
                if spans and s < spans[-1][1]:
                    spans[-1] = (spans[-1][0], max(spans[-1][1], e))
                else:
                    spans.append((s, e))
                break
    return spans


def card_span(text: str, start: int, end: int) -> tuple[int, int] | None:
    """卡號正則命中 text[start:end] 後決定卡號範圍（規格第 5 節）。

    僅為相容保留；偵測流程改用 card_spans（可找出多張卡號、合併重疊候選）。

    整串通過 Luhn → 整串；否則在數字群組邊界上找 13–19 位、通過 Luhn 的最長子字串
    （同長取最靠前），回傳其絕對位置（不含前後分隔符）；都沒有 → None。
    """
    groups = _digit_groups(text, start, end)
    if groups is None:
        return None
    whole = "".join(g[2] for g in groups)
    if _CARD_MIN <= len(whole) <= _CARD_MAX and luhn_valid(whole):
        return (start, end)
    best: tuple[int, int, int] | None = None  # (數字數, 絕對起點, 絕對終點)
    for a in range(len(groups)):
        digits = ""
        for b in range(a, len(groups)):
            digits += groups[b][2]
            n = len(digits)
            if n > _CARD_MAX:
                break
            if n >= _CARD_MIN and luhn_valid(digits) and (best is None or n > best[0]):
                best = (n, groups[a][0], groups[b][1])
    return None if best is None else (best[1], best[2])
