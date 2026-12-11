"""試跑：用（尚未儲存的）設定跑一次偵測與遮罩，標出每處被遮的位置；被誤遮時列出可選的放行範圍。

只回傳結果給畫面，不寫 log、不計入 /stats、不送 Elasticsearch。
"""
import re
import unicodedata
from dataclasses import dataclass, replace

from ..config import Config
from ..detector import detect
from ..detector.context import (CONTEXT_TYPES, DEFAULT_NOT_SENSITIVE, DEFAULT_SENSITIVE, _compile,
                                normalize_key)
from ..detector.fields import escape_view, find_values
from ..redact import _merge, redact
from .view import TYPE_LABELS


@dataclass(frozen=True)
class Mark:
    start: int  # 原文位置
    end: int
    type: str
    label: str
    source: str  # "builtin" | "custom"
    replacement: str


# 號碼前面可當提示詞的一段：連續中文，或英文字（可用 _ - 連接）；不含數字
_HINT_WORD = re.compile(r"[㐀-䶿一-鿿豈-﫿]+|[A-Za-z]+(?:[_\-][A-Za-z]+)*")
_ALNUM = re.compile(r"[^\W_]")
_BUILTIN_HINTS = frozenset(normalize_key(w) for w in (*DEFAULT_SENSITIVE, *DEFAULT_NOT_SENSITIVE))


def trial(config: Config, text: str) -> tuple[str, list[Mark]]:
    """遮罩後文字與每處被遮的標記；原樣保留的命中（只記錄不遮）不標。"""
    findings = detect(text, config)
    out, merged = redact(text, findings, config, preview=True)  # 只顯示代號的樣子，不算真代號
    # redact 回傳的位置是遮罩後文字的；原文位置取自同一套合併（順序、個數相同）
    spans = _merge(findings)
    custom = {r.name for r in config.custom}
    marks = []
    for (s, e), f in zip(((g.start, g.end) for g in spans), merged, strict=True):
        rep = out[f.start:f.end]
        if rep == text[s:e]:
            continue
        source = "custom" if f.type in custom else "builtin"
        marks.append(Mark(s, e, f.type, TYPE_LABELS.get(f.type, f.type), source, rep))
    return out, marks


def _nearest_word(config: Config, view: str, start: int, others: list[Mark]) -> str | None:
    """號碼前 window 個字內最近的一段中文或英文詞（在 escape_view 上找，與偵測相同）；
    詞與號碼之間不得有數字、不跨行、不取別處被遮的字；單一英文字母不算。"""
    line = max(view.rfind("\n", 0, start), view.rfind("\r", 0, start)) + 1
    lo = max(line, start - config.context.window)
    best = None
    for m in _HINT_WORD.finditer(view, line, start):
        if m.end() < lo or any(o.start < m.end() and m.start() < o.end for o in others):
            continue
        if any(unicodedata.category(c) == "Nd" for c in view[m.end():start]):
            continue
        best = m
    if best is None or re.fullmatch(r"[A-Za-z]", best.group()):
        return None
    return best.group()


def _hint_word(config: Config, text: str, view: str, hit: Mark, others: list[Mark]) -> str | None:
    """建議的「前面寫這個詞就不要遮」；只給加進設定後真的能放行這個號碼的詞。"""
    word = _nearest_word(config, view, hit.start, others)
    if word is None:
        return None
    rules = config.context
    key = normalize_key(word)
    # 已經是提示詞（含暫停的內建詞）的不給：設定裡加不進去
    if key in _BUILTIN_HINTS or key in rules.sensitive or key in rules.not_sensitive:
        return None
    # 詞裡含「是個資」的詞（如「客戶身分證字號」）：同處結尾時偵測以「是個資」為準，加了也沒用
    if rules.sensitive_re is not None and rules.sensitive_re.search(word[::-1]):
        return None
    # 實際試一次：把詞加進「不是個資」後，點的這個號碼不再被遮才建議
    added = replace(rules, not_sensitive=rules.not_sensitive | {key},
                    not_sensitive_re=_compile((*rules.not_sensitive_words, word), rules.window))
    _, marks = trial(replace(config, context=added), text)
    if any(m.start < hit.end and hit.start < m.end for m in marks):
        return None
    return word


_QUOTES_SPACE = " \t\r\n\"'"


def _field(text: str, view: str, hit: Mark) -> tuple[str, bool] | None:
    """包住號碼的最內層欄位（只用鍵名確定的欄位）：(小寫欄位名稱, 值是否就是這個號碼)。"""
    inner = None
    for key, s, e, _allow_end, _ks, _closed, certain, _bare in find_values(text, view):
        if certain and s <= hit.start and hit.end <= e and (inner is None or s >= inner[0]):
            inner = (s, key, text[s:e].strip(_QUOTES_SPACE) == text[hit.start:hit.end])
    return inner[1:] if inner else None


def release_options(config: Config, text: str, start: int, end: int) -> list[dict]:
    """使用者點了 start..end 那處被遮的地方：依序列出可放行的範圍；那裡沒被遮則回空清單。"""
    _, marks = trial(config, text)
    hit = next((m for m in marks if m.start < end and start < m.end), None)
    if hit is None:
        return []
    view = escape_view(text)
    field = _field(text, view, hit)
    options: list[dict] = []
    if hit.type in CONTEXT_TYPES:
        word = _hint_word(config, text, view, hit, [m for m in marks if m is not hit])
        if word is not None:
            options.append({"kind": "hint", "word": word})
        if field is not None and field[1]:  # 欄位值就是這個號碼才給（msg 這類自由文字欄位不給）
            options.append({"kind": "field", "field": field[0]})
    options.append({"kind": "value", "value": text[hit.start:hit.end]})
    if field is not None:
        options.append({"kind": "allow_field", "field": field[0]})
    if hit.source == "custom":
        options.append({"kind": "edit_custom", "name": hit.type})
    return options


def check_examples(config: Config, rule_name: str, examples: list[str], counter_examples: list[str]) -> list[dict]:
    """用閘門實際結果檢查例子：要遮的例子，每個英數字都要落在這條規則（rule_name）自己的遮罩範圍內；
    不該遮的必須完全不變。config 須已含此規則。"""
    rows = []
    for text in examples:
        after, marks = trial(config, text)
        own = [m for m in marks if m.type == rule_name]
        chars = [m.start() for m in _ALNUM.finditer(text)]
        ok = bool(chars) and all(any(m.start <= i < m.end for m in own) for i in chars)
        rows.append({"text": text, "after": after, "expected": "mask", "ok": ok})
    for text in counter_examples:
        after = trial(config, text)[0]
        rows.append({"text": text, "after": after, "expected": "keep", "ok": after == text})
    return rows
