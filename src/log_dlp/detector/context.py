"""上下文提示詞：欄位名稱與號碼前面的字，判斷四種類型的命中「是個資」或「不是個資」。

全部為純函式，只用標準函式庫。提示結果為 ("sensitive", 類型)、("not_sensitive", None) 或 None。
"""
import re
import unicodedata
from dataclasses import dataclass, field

from log_dlp.detector.builtin import KEYWORD_WORDS
from log_dlp.detector.fullwidth import fold_fullwidth

CONTEXT_TYPES = frozenset({"tw_id", "arc_id", "card_number", "phone"})

DEFAULT_NOT_SENSITIVE: tuple[str, ...] = (
    "order_id", "order_no", "tracking_no", "shipment_id", "invoice_no", "transaction_id", "txn_id", "ref_no",
    "request_id", "product_id", "sku", "serial_no", "version", "build",
    "訂單編號", "訂單號碼", "物流單號", "交易序號", "發票號碼", "產品序號", "版本",
)

DEFAULT_SENSITIVE: dict[str, str] = {
    **dict.fromkeys(("id_no", "idno", "national_id", "citizen_id", "id_number", "personal_id",
                     "身分證", "身分證字號", "身分證號", "身份證", "身份證字號", "身份證號"), "tw_id"),
    **dict.fromkeys(("arc_no", "arc_id", "resident_id", "居留證", "居留證號", "統一證號"), "arc_id"),
    **dict.fromkeys(("card_no", "card_number", "cc_number", "credit_card", "pan", "卡號", "信用卡", "信用卡號"),
                    "card_number"),
    **dict.fromkeys(("phone", "mobile", "tel", "cellphone", "phone_no", "手機", "電話", "手機號碼", "聯絡電話"),
                    "phone"),
}

# 只認 ASCII 的分隔符與大小寫：Unicode 不分大小寫會讓 ſ、K 等於 s、k
_SEP_CLASS = r"[_\-.\s\u3000]"          # 再補上全形空白（re.ASCII 的 \s 不含 U+3000）
_SEP = re.compile(_SEP_CLASS + "+", re.ASCII)
_ASCII_ALNUM = re.compile(r"[A-Za-z0-9]")
_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")

Hint = tuple[str, str | None]


def normalize_key(key: str) -> str:
    return _SEP.sub("", key).translate(_LOWER)


def field_key(word: str) -> str:
    """欄位名稱型提示詞的比對鍵：再整個轉小寫（含非 ASCII，例如全形 ＰＩＮ、Ä）。

    detect 與 process 都把紀錄／JSON 的鍵整個轉小寫（str.lower），詞也得一起轉才對得上；
    只會多遮不會少遮，所以 ſ、K 的顧慮（只影響「不是個資」）不適用。設定檢查重複也用這個鍵。"""
    return normalize_key(word).lower()


@dataclass(frozen=True)
class ContextRules:
    enabled: bool
    window: int
    sensitive: dict[str, str]           # 正規化後的提示詞 → 類型
    not_sensitive: frozenset[str]       # 正規化後的提示詞
    sensitive_re: re.Pattern | None     # 比對「反轉後」的文字，見 _hint_pattern
    not_sensitive_re: re.Pattern | None
    # 給畫面看的原文寫法（已扣掉 disable；正規化後相同的詞只留一個），偵測不用
    sensitive_words: dict[str, str] = field(default_factory=dict)
    not_sensitive_words: tuple[str, ...] = ()
    # 指向四類以外類型的提示詞：只看欄位名稱（整個名稱），句子裡寫了不算
    field_words: dict[str, str] = field(default_factory=dict)          # field_key 後的詞 → 類型
    field_words_display: dict[str, str] = field(default_factory=dict)  # 原文寫法 → 類型，給畫面看
    keyword_off: frozenset[str] = frozenset()  # 正規化後、被 disable 的內建欄位名稱（password、api_key…）


def _hint_pattern(hint: str, window: int) -> str:
    """提示詞「反轉後」的正則：從號碼往前逐一試詞的結尾位置，第一個命中就是最靠近號碼的詞。

    詞內分隔符處可有可無、可連續（至多 window 個）；兩端是英數字時前後不得接英數字（中文端原樣比對）。
    反轉後，原本詞尾的斷詞檢查變成開頭的 lookbehind，詞頭的變成結尾的 lookahead。
    """
    parts = [p for p in _SEP.split(hint.strip()) if p]
    sep = _SEP_CLASS + "{0,%d}" % max(1, window)
    body = sep.join(re.escape(p[::-1]) for p in reversed(parts))
    tail = r"(?<![A-Za-z0-9])" if _ASCII_ALNUM.match(parts[-1][-1]) else ""
    head = r"(?![A-Za-z0-9])" if _ASCII_ALNUM.match(parts[0][0]) else ""
    return tail + body + head


def _compile(hints, window: int, types: dict[str, str] | None = None) -> re.Pattern | None:
    """句子提示的正則。比對的文字已折成半形（detect 的檢視），詞也用同一張表折疊（會員ＩＤ → 會員ID）。"""
    folded = {fold_fullwidth(h.strip()): None if types is None else types[h] for h in hints if normalize_key(h)}
    words = sorted(folded, key=len, reverse=True)
    if not words:
        return None
    if types is None:
        alts = (_hint_pattern(h, window) for h in words)
    else:
        # 每個「是個資」詞包成具名群組，名稱帶類型（hex），命中時一定取得到類型
        alts = ("(?P<g%d_%s>%s)" % (i, folded[h].encode().hex(), _hint_pattern(h, window))
                for i, h in enumerate(words))
    return re.compile("|".join(alts), re.ASCII | re.IGNORECASE)


def build_rules(enabled: bool = True, window: int = 10, add_sensitive: dict[str, str] | None = None,
                add_not_sensitive: tuple[str, ...] = (), disable: tuple[str, ...] = ()) -> ContextRules:
    off = {normalize_key(d) for d in disable}
    words = {h.strip(): t for h, t in {**DEFAULT_SENSITIVE, **(add_sensitive or {})}.items()
             if normalize_key(h) and normalize_key(h) not in off}
    # 四類的詞走原本的欄位名稱＋句子提示；其他類型的詞只看欄位名稱
    sens = {h: t for h, t in words.items() if t in CONTEXT_TYPES}
    fields = {h: t for h, t in words.items() if t not in CONTEXT_TYPES}
    not_sens = [h for h in (*DEFAULT_NOT_SENSITIVE, *add_not_sensitive) if normalize_key(h) and normalize_key(h) not in off]
    return ContextRules(
        enabled=enabled, window=window,
        sensitive={normalize_key(h): t for h, t in sens.items()},
        not_sensitive=frozenset(normalize_key(h) for h in not_sens),
        sensitive_re=_compile(sens, window, sens), not_sensitive_re=_compile(not_sens, window),
        sensitive_words={w: t for w, t in {normalize_key(h): (h, t) for h, t in sens.items()}.values()},
        not_sensitive_words=tuple({normalize_key(h): h for h in reversed(not_sens)}.values())[::-1],
        field_words={field_key(h): t for h, t in fields.items()},
        field_words_display={w: t for w, t in {field_key(h): (h, t) for h, t in fields.items()}.values()},
        keyword_off=frozenset({normalize_key(w) for w in KEYWORD_WORDS} & off),
    )


def field_hint(key: str | None, rules: ContextRules) -> str | None:
    """四類以外的提示詞：只比對整個欄位名稱（不看後段），命中回傳類型名稱。"""
    if not rules.enabled or not key:
        return None
    return rules.field_words.get(field_key(key))


def key_hint(key: str | None, rules: ContextRules) -> Hint | None:
    if not rules.enabled or not key:
        return None
    k = normalize_key(key)
    if k in rules.sensitive:
        return ("sensitive", rules.sensitive[k])
    if k in rules.not_sensitive:
        return ("not_sensitive", None)
    return None


def _nearest(pattern: re.Pattern | None, hints, text: str, lo: int, start: int, window: int,
             skip: tuple[tuple[int, int], ...] = (), floor: int = 0) -> tuple[int, re.Match] | None:
    """回傳結尾最靠近 start、且結尾不早於 lo 的命中（結尾位置, match）；整個落在 skip 某範圍內的命中略過。

    floor 之前的文字不看（詞本身也不得從 floor 之前開始）。"""
    if pattern is None:
        return None
    # 命中長度上限：正規化長度 + 每個字之間至多 window 個分隔符；多取一個字給詞頭的斷詞檢查。
    # 只在 lo..start 這 window+1 個結尾位置上各試一次（反轉後的錨定比對），找到即停
    reach = max(map(len, hints)) * (max(1, window) + 1)
    rev = text[max(floor, lo - reach - 1):start][::-1]
    for k in range(start - lo + 1):
        m = pattern.match(rev, k)
        if m and not any(a <= start - m.end() and start - k <= b for a, b in skip):
            return start - k, m
    return None


def _after_last_digit(text: str, lo: int, start: int) -> int:
    # 提示詞與號碼之間不得夾任何十進位數字（含全形等 Unicode Nd）
    for i in range(start - 1, lo - 1, -1):
        if unicodedata.category(text[i]) == "Nd":
            return i + 1
    return lo


def text_hint(text: str, start: int, rules: ContextRules, skip: tuple[tuple[int, int], ...] = ()) -> Hint | None:
    """skip：原文中的範圍，整個落在其中的提示詞不算（例如包住號碼的「是個資」欄位鍵本身）。"""
    if not rules.enabled:
        return None
    line = max(text.rfind("\n", 0, start), text.rfind("\r", 0, start)) + 1  # 不跨換行（規格第 10 節）
    lo = _after_last_digit(text, max(line, start - rules.window), start)
    sens = _nearest(rules.sensitive_re, rules.sensitive, text, lo, start, rules.window, skip, line)
    not_sens = _nearest(rules.not_sensitive_re, rules.not_sensitive, text, lo, start, rules.window, skip, line)
    if sens and (not not_sens or sens[0] >= not_sens[0]):
        return ("sensitive", bytes.fromhex(sens[1].lastgroup.split("_", 1)[1]).decode())
    if not_sens:
        return ("not_sensitive", None)
    return None


def combine(*hints: Hint | None) -> Hint | None:
    for h in hints:
        if h and h[0] == "sensitive":
            return h
    return ("not_sensitive", None) if any(h and h[0] == "not_sensitive" for h in hints) else None
