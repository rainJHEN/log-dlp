"""給畫面看的規則清單（每列遮前 → 遮後）與兩份設定之間的白話差異。

遮後一律是閘門對合成假例子實際跑 detect + redact 的結果；不載入 ruamel、fastapi。
"""
import re
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from ..config import BUILTIN_DEFAULTS, Config, CustomRule
from ..detector import SECRET_TYPES, detect
from ..detector.builtin import KEYWORD_WORDS
from ..detector.context import CONTEXT_TYPES, DEFAULT_NOT_SENSITIVE, DEFAULT_SENSITIVE, normalize_key
from ..redact import redact

# ---- 共用名詞（畫面用語）----------------------------------------------------

TYPE_LABELS = {"tw_id": "身分證", "arc_id": "居留證", "card_number": "信用卡號", "phone": "手機", "email": "Email",
               "cvv": "CVV", "password": "密碼", "api_key": "金鑰", "jwt": "JWT", "ubn": "統一編號", "ip": "IP"}
ACTION_LABELS = {"mask": "整段遮掉", "hmac": "假名化（換成固定代號）", "keep_last4": "只留後四碼",
                 "drop": "整段刪掉（看不出是什麼類型）", "mask_phone": "手機格式（09**-***-678）",
                 "mask_email": "Email 格式（a***@example.com）", "report": "只記錄不遮", "keep_ends": "自訂"}
SAMPLES = {"tw_id": "A123456789", "arc_id": "A800000014", "card_number": "4111 1111 1111 1111",
           "phone": "0912-345-678", "email": "amy@example.com", "cvv": "cvv=123", "password": "password=hunter2",
           "api_key": "api_key=sk_test_abcdefghijklmnop1234", "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
           "ubn": "04595257", "ip": "10.0.0.1"}

# 「打錯也照遮」的例子：檢查碼不對的假號碼（手機沒有檢查碼，照用一般樣本）
_TYPO_SAMPLES = {"tw_id": "A123456788", "arc_id": "A800000015", "card_number": "4111 1111 1111 1112",
                 "phone": "0912-345-678"}
_NOT_MASK_SAMPLE = "A123456789"
# 欄位名稱型提示詞（四類以外的類型）的示範值：寫成 欄位名稱=值；自訂類型用它的第一個例子
_FIELD_SAMPLES = {"password": "hunter2", "cvv": "123", "api_key": "sk_test_abcdefghijklmnop1234",
                  "email": "amy@example.com", "jwt": SAMPLES["jwt"], "ip": "10.0.0.1", "ubn": "04595257"}
_FIELD_FALLBACK = "ABC123"
HMAC_OFF_LABEL = "假名化（未啟用，目前以整段遮掉代替）"
NO_EXAMPLE = "（沒有例子）"
_OFF_LABEL = "不遮"
DEFAULT_ALLOW_FIELDS = ("rid", "trace_id")

_BUILTIN_SENSITIVE = {normalize_key(w): w for w in DEFAULT_SENSITIVE}
_BUILTIN_NOT_SENSITIVE = {normalize_key(w): w for w in DEFAULT_NOT_SENSITIVE}
# 內建欄位名稱（password、api_key…）：正規化後相同的寫法合成一組，第一個寫法當代表
_BUILTIN_KEYWORDS: dict[str, tuple[str, ...]] = {}
for _w in KEYWORD_WORDS:
    _BUILTIN_KEYWORDS[normalize_key(_w)] = (*_BUILTIN_KEYWORDS.get(normalize_key(_w), ()), _w)


@dataclass(frozen=True)
class Row:
    id: str
    group: str
    label: str
    before: str
    after: str
    source: str
    paused: bool
    action: str | None
    action_label: str | None
    detail: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Change:
    text: str
    exposes: bool
    example: str | None
    after: str | None = None  # 例子在新設定下實際遮出來的樣子；跟 example 一樣就是原樣出現


# ---- 小工具 ------------------------------------------------------------------

def _run(text: str, config: Config) -> str:
    return redact(text, detect(text, config), config, preview=True)[0]  # 畫面只顯示代號的樣子


def _ends(config: Config, name: str) -> dict[str, Any]:
    k = config.keep_ends.get(name)
    return {"front": k.front, "back": k.back, "char": k.char} if k else {}


def _action_label(action: str, ends: dict[str, Any]) -> str:
    if action == "keep_ends" and ends:
        return f"自訂（保留前 {ends['front']}、後 {ends['back']} 碼）"
    return ACTION_LABELS.get(action, _OFF_LABEL)


def hmac_label(config: Config) -> str:
    """選單上「假名化」的寫法：沒有金鑰時照實說明閘門目前以整段遮掉代替。"""
    return ACTION_LABELS["hmac"] if config.pepper is not None else HMAC_OFF_LABEL


def action_labels(config: Config) -> dict[str, str]:
    """畫面選單上每種遮法的寫法（假名化依有沒有金鑰而不同）。"""
    return {**ACTION_LABELS, "hmac": hmac_label(config)}


def _row_label(config: Config, name: str, action: str, ends: dict[str, Any]) -> str:
    """清單上的遮法；假名化缺金鑰或缺前綴時閘門以整段遮掉代替，照實標示。"""
    if action == "hmac" and name not in config.hmac_prefix:
        return HMAC_OFF_LABEL
    return hmac_label(config) if action == "hmac" else _action_label(action, ends)


def _hint_before(word: str, sample: str) -> str:
    """英數字的詞當欄位名稱示範（order_id=…），中文詞當號碼前面寫的字（訂單編號 …）。"""
    return f"{word}={sample}" if word.isascii() else f"{word} {sample}"


def _example_text(rule: CustomRule, example: str) -> str:
    """欄位型的自訂規則要寫成 欄位=值 才會被認出。"""
    return f"{rule.field}={example}" if rule.field else example


def _custom_before(rule: CustomRule) -> str | None:
    return _example_text(rule, rule.examples[0]) if rule.examples else None


# ---- 各組的狀態（describe_changes 與 rules_view 共用）-------------------------

def _builtin_state(config: Config, name: str) -> tuple[bool, str, dict[str, Any]]:
    paused = name in config.builtin_paused
    action = config.builtin_paused[name] if paused else config.builtin[name]
    return paused, action, _ends(config, name)


class _Hint(NamedTuple):
    """一個「是個資」提示詞。mode：typo＝四類（前面寫這個字時打錯也遮）；field＝其他類型（只看欄位名稱）。"""
    word: str                    # 代表寫法（列的 id、暫停／恢復用的就是它）
    type: str
    paused: bool
    spellings: tuple[str, ...]   # 正規化後相同、合成一列的所有寫法（內建欄位名稱才可能多個）
    before: str

    @property
    def mode(self) -> str:
        return "typo" if self.type in CONTEXT_TYPES else "field"


def _type_label(type_: str) -> str:
    return TYPE_LABELS.get(type_, type_)  # 自訂類型的名稱就是規則名稱


def _hint_sample(config: Config, word: str, type_: str) -> str:
    if type_ in CONTEXT_TYPES:
        return _hint_before(word, _TYPO_SAMPLES[type_])
    rule = next((r for r in config.custom if r.name == type_), None)
    value = _FIELD_SAMPLES.get(type_) or (rule.examples[0] if rule and rule.examples else _FIELD_FALLBACK)
    return f"{word}={value}"


def _sensitive_words(config: Config) -> dict[str, _Hint]:
    """正規化後的詞 → 提示詞；依類型排序（跟清單上類型的順序一致）。
    內建詞用內建寫法，暫停的內建詞（含內建欄位名稱）也列出。"""
    found: dict[str, tuple[tuple[str, ...], str, bool]] = {}
    ctx = config.context
    for word, type_ in (*ctx.sensitive_words.items(), *ctx.field_words_display.items()):
        key = normalize_key(word)
        found[key] = ((_BUILTIN_SENSITIVE.get(key, word),), type_, False)
    for key, word in _BUILTIN_SENSITIVE.items():
        if key not in found and key not in _BUILTIN_NOT_SENSITIVE:
            found[key] = ((word,), DEFAULT_SENSITIVE[word], True)
    for key, spellings in _BUILTIN_KEYWORDS.items():
        if key not in found:
            found[key] = (spellings, KEYWORD_WORDS[spellings[0]], key in ctx.keyword_off)
    order = {t: i for i, t in enumerate((*BUILTIN_DEFAULTS, *(r.name for r in config.custom)))}
    items = sorted(found.items(), key=lambda kv: order.get(kv[1][1], len(order)))
    return {key: _Hint(sp[0], type_, paused, sp, _hint_sample(config, sp[0], type_))
            for key, (sp, type_, paused) in items}


def _not_sensitive_words(config: Config) -> dict[str, tuple[str, bool]]:
    out: dict[str, tuple[str, bool]] = {}
    for word in config.context.not_sensitive_words:
        key = normalize_key(word)
        out[key] = (_BUILTIN_NOT_SENSITIVE.get(key, word), False)
    for key, word in _BUILTIN_NOT_SENSITIVE.items():
        if key not in out and key not in _BUILTIN_SENSITIVE:
            out[key] = (word, True)
    return out


def _fields(config: Config) -> dict[str, tuple[str, bool]]:
    """小寫欄位名稱 → (顯示的寫法, 是否暫停)；內建欄位排前面。"""
    rank = {f: i for i, f in enumerate(DEFAULT_ALLOW_FIELDS)}
    active = sorted(config.allow_fields, key=lambda f: (rank.get(f, len(rank)), f))
    out = {f: (f, False) for f in active}
    for f in config.allow_paused_fields:
        out.setdefault(f.lower(), (f, True))
    return out


# ---- 清單 --------------------------------------------------------------------

def _type_rows(config: Config) -> list[Row]:
    rows = []
    for name in BUILTIN_DEFAULTS:
        paused, action, ends = _builtin_state(config, name)
        before = SAMPLES[name]
        detail = {**ends, "prefix": config.hmac_prefix[name]} if action == "hmac" else ends
        rows.append(Row(f"type:{name}", "type", TYPE_LABELS[name], before, _run(before, config), "builtin", paused,
                        action, _row_label(config, name, action, ends), detail))
    for rule in config.custom:
        ends = _ends(config, rule.name)
        before = _custom_before(rule)
        detail = {"pattern": rule.pattern.pattern if rule.pattern else None, "field": rule.field,
                  "description": rule.description, "examples": list(rule.examples),
                  "counter_examples": list(rule.counter_examples), **ends}
        if rule.action == "hmac":
            detail["prefix"] = rule.prefix
        rows.append(Row(f"custom:{rule.name}", "type", rule.name, before or NO_EXAMPLE,
                        _run(before, config) if before else "", "custom", False, rule.action,
                        _row_label(config, rule.name, rule.action, ends), detail))
    return rows


def _sensitive_hint_rows(config: Config) -> list[Row]:
    rows = []
    for key, h in _sensitive_words(config).items():
        type_label = _type_label(h.type)
        label = (f"前面寫「{h.word}」（{type_label}，打錯也遮）" if h.mode == "typo" else
                 f"欄位名稱「{'、'.join(h.spellings)}」（{type_label}）")
        source = "builtin" if key in _BUILTIN_SENSITIVE or key in _BUILTIN_KEYWORDS else "custom"
        rows.append(Row(f"shint:{h.word}", "sensitive_hint", label, h.before, _run(h.before, config), source,
                        h.paused, None, None,
                        {"kind": "sensitive", "word": h.word, "type": h.type, "mode": h.mode,
                         "type_label": type_label, "words": list(h.spellings)}))
    return rows


def _not_mask_rows(config: Config) -> list[Row]:
    rows = []
    for key, (word, paused) in _not_sensitive_words(config).items():
        before = _hint_before(word, _NOT_MASK_SAMPLE)
        label = f"欄位名稱 {word}" if word.isascii() else f"前面寫「{word}」"
        source = "builtin" if key in _BUILTIN_NOT_SENSITIVE else "custom"
        rows.append(Row(f"hint:{word}", "hint", label, before, _run(before, config), source, paused, None, None,
                        {"kind": "not_sensitive", "word": word}))
    for value in dict.fromkeys(config.allow_values):
        rows.append(Row(f"value:{value}", "value", f"號碼 {value}", value, _run(value, config), "custom", False,
                        None, None, {"value": value}))
    for key, (name, paused) in _fields(config).items():
        before = f"{name}={_NOT_MASK_SAMPLE}"
        source = "builtin" if key in DEFAULT_ALLOW_FIELDS else "custom"
        rows.append(Row(f"field:{name}", "field", f"欄位 {name}", before, _run(before, config), source, paused,
                        None, None, {"field": name}))
    return rows


def rules_view(config: Config) -> dict:
    return {"mask": [*_type_rows(config), *_sensitive_hint_rows(config)], "not_mask": _not_mask_rows(config)}


# ---- 版本差異 ----------------------------------------------------------------

_STRONG = frozenset({"mask", "hmac", "drop"})
_KEPT = {"keep_last4": 4, "mask_phone": 5, "mask_email": 1}


def _strength(action: str, ends: dict[str, Any]) -> tuple[int, int]:
    """(等級, 負的露出字數)：越大越嚴。off、report 不遮；格式型遮法以露出幾個字比較。"""
    if action in _STRONG:
        return 2, 0
    if action in _KEPT:
        return 1, -_KEPT[action]
    if action == "keep_ends":
        return 1, -(ends.get("front", 0) + ends.get("back", 0))
    return 0, 0


def _weaker(old: tuple[str, dict], new: tuple[str, dict]) -> bool:
    return _strength(*new) < _strength(*old)


def _shown(text: str, exposes: bool, example: str, new: Config) -> Change:
    """遮得比較少的改動：附上例子與它在新設定下實際的樣子（可能原樣，也可能只是遮得少一點）。"""
    return Change(text, True, example, _run(example, new)) if exposes else Change(text, False, None)


def _visible(before: str, text: str) -> int:
    """text 裡還看得到 before 的幾個英數字（跟畫面 visibleCount 同一套：[類型] 不算，按順序對）。"""
    a = [c for c in before if c.isalnum()]
    b = [c for c in re.sub(r"\[[^\]]*\]", "", text) if c.isalnum()]
    prev = [0] * (len(b) + 1)
    for ca in a:
        cur = [0]
        for j, cb in enumerate(b, 1):
            cur.append(prev[j - 1] + 1 if ca == cb else max(prev[j], cur[j - 1]))
        prev = cur
    return prev[-1]


def _exposure(text: str, example: str, old: Config, new: Config) -> Change:
    """項目不見或放行時用實際結果判斷：原樣出現、或看得到的比現在多才算露出；
    另一條規則照樣遮（例如只是改名）就不算。"""
    after = _run(example, new)
    if after == example or _visible(example, after) > _visible(example, _run(example, old)):
        return Change(text, True, example, after)
    return Change(text, False, None)


def _builtin_changes(old: Config, new: Config) -> list[Change]:
    changes = []
    for name in BUILTIN_DEFAULTS:
        label, (op, oa, oe), (np_, na, ne) = TYPE_LABELS[name], _builtin_state(old, name), _builtin_state(new, name)
        old_eff = ("off", {}) if op else (oa, oe)
        new_eff = ("off", {}) if np_ else (na, ne)
        exposes = _weaker(old_eff, new_eff)
        if (oa, oe) != (na, ne):
            changed = exposes and op == np_
            changes.append(_shown(f"{label}改成{_action_label(na, ne)}", changed, SAMPLES[name], new))
        if op != np_:
            paused = np_ and exposes
            changes.append(_shown(f"{'暫停遮' if np_ else '恢復遮'}：{label}", paused, SAMPLES[name], new))
    return changes


def _custom_changes(old: Config, new: Config) -> list[Change]:
    changes = []
    olds, news = {r.name: r for r in old.custom}, {r.name: r for r in new.custom}
    for name, rule in olds.items():
        if name not in news:
            example = _custom_before(rule)
            changes.append(_exposure(f"不再遮：{name}", example, old, new) if example else
                           Change(f"不再遮：{name}", True, None))
    for name, rule in news.items():
        if name not in olds:
            changes.append(Change(f"新增要遮：{name}", False, None))
            continue
        before = olds[name]
        if (before, _ends(old, name)) == (rule, _ends(new, name)):
            continue
        # 原本認得的例子現在原樣出現，或遮法變寬鬆
        texts = (_example_text(before, e) for e in before.examples)
        example = next((t for t in texts if _run(t, new) == t), None)
        exposes = example is not None or _weaker((before.action, _ends(old, name)), (rule.action, _ends(new, name)))
        if exposes and example is None:
            example = _custom_before(before)
        changes.append(_shown(f"修改要遮：{name}", exposes, example, new) if example else
                       Change(f"修改要遮：{name}", exposes, None))
    return changes


def _toggle_changes(old: Config, new: Config, olds: dict, news: dict, paused_of, what, exposes_when_on: bool,
                    example_of) -> list[Change]:
    """一組可新增／刪除／暫停的項目；exposes_when_on：項目生效時是否讓號碼原樣出現（放行類為 True）。
    what：說明文字的樣板（{name} 換成項目名稱），或依項目給樣板的函式。"""
    changes = []
    for key in (*olds, *(k for k in news if k not in olds)):
        o, n = olds.get(key), news.get(key)
        o_on = o is not None and not paused_of(o)
        n_on = n is not None and not paused_of(n)
        if o_on == n_on and (o is None) == (n is None):
            continue
        name = (n or o)[0]
        if o is None:
            verb = "新增"
        elif n is None:
            verb = "刪除"
        else:
            verb = "恢復" if n_on else "暫停"
        exposes = (n_on and not o_on) if exposes_when_on else (o_on and not n_on)
        template = what(n or o) if callable(what) else what
        text = f"{verb}{template.format(name=name)}"
        changes.append(_exposure(text, example_of(n or o), old, new) if exposes else Change(text, False, None))
    return changes


def _newly_shown(old: Config, new: Config, probes) -> str | None:
    """第一個在舊設定會被遮、在新設定原樣出現的合成例子；用實際結果判斷，不猜。"""
    return next((p for p in probes if _run(p, old) != p and _run(p, new) == p), None)


def _effect_change(old: Config, new: Config, text: str, probes) -> Change:
    example = _newly_shown(old, new, probes)
    return Change(text, example is not None, example)


def _hint_type_changes(old: Config, new: Config) -> list[Change]:
    changes = []
    olds, news = _sensitive_words(old), _sensitive_words(new)
    for key, h in news.items():
        before = olds.get(key)
        if before is None or before.type == h.type or h.paused or before.paused:
            continue
        text = (f"前面寫「{h.word}」（打錯也遮）改成對應{_type_label(h.type)}" if before.mode == "typo" else
                f"欄位名稱「{h.word}」改成當成{_type_label(h.type)}")
        changes.append(_effect_change(old, new, text, [before.before]))
    return changes


def _own_patterns(config: Config) -> list[str]:
    """使用者自己寫的放行規則（allow_patterns 最後幾條是由指定號碼轉成的，不算）。"""
    own = config.allow_patterns[:len(config.allow_patterns) - len(config.allow_values)]
    return [p.pattern for p in own]


def _pattern_changes(old: Config, new: Config) -> list[Change]:
    o, n = _own_patterns(old), _own_patterns(new)
    added, removed = len([p for p in n if p not in o]), len([p for p in o if p not in n])
    changes = []
    if added:
        changes.append(Change(f"新增 {added} 條自己寫的放行規則（符合的號碼不遮）", True, None))
    if removed:
        changes.append(Change(f"刪除 {removed} 條自己寫的放行規則", False, None))
    return changes


def _hint_probes(old: Config, new: Config, gap: int = 0) -> list[str]:
    """用新舊設定實際有的詞造例子（使用者可能停用內建詞、改用自己的詞）：每個詞各造
    「前面寫的字」（離號碼 gap 個字）與「欄位名稱」兩種寫法；某一種詞兩邊都沒有時才用內建詞。"""
    sens = {**old.context.sensitive_words, **new.context.sensitive_words} or dict(DEFAULT_SENSITIVE)
    not_sens = [*dict.fromkeys((*old.context.not_sensitive_words, *new.context.not_sensitive_words))]
    pairs = [*((w, _TYPO_SAMPLES[t]) for w, t in sens.items()),
             *((w, _NOT_MASK_SAMPLE) for w in not_sens or DEFAULT_NOT_SENSITIVE)]
    # 例子挑使用者自己的詞優先、中文詞優先，讀起來最像畫面上那一列
    builtin = {*_BUILTIN_SENSITIVE, *_BUILTIN_NOT_SENSITIVE}
    pairs.sort(key=lambda p: (normalize_key(p[0]) in builtin, p[0].isascii()))
    filler = "…" * gap
    return [p for w, sample in pairs for p in (f"{w} {filler}{sample}", f"{w}={sample}")]


def _detection_changes(old: Config, new: Config) -> list[Change]:
    """整體判斷方式的開關。每一項兩個方向都可能讓號碼原樣出現，所以一律用實際結果判斷 exposes。"""
    changes = []
    o, n = old.context, new.context
    if o.enabled != n.enabled:
        text = ("開啟：看號碼前面寫的字（寫「身分證」等字時打錯一碼也遮、寫「訂單編號」等字時不遮）" if n.enabled else
                "關閉：看號碼前面寫的字（寫「身分證」等字時打錯一碼就不遮、寫「訂單編號」等字時也照遮）")
        changes.append(_effect_change(old, new, text, _hint_probes(old, new)))
    if o.window != n.window:
        text = f"號碼前面要看的字數從 {o.window} 個改成 {n.window} 個"
        changes.append(_effect_change(old, new, text, _hint_probes(old, new, min(o.window, n.window))))
    if old.checksum != new.checksum:
        text = ("開啟檢查碼驗證：身分證、居留證、信用卡號打錯一碼就不遮，統一編號要算得通才算" if new.checksum else
                "關閉檢查碼驗證：身分證、居留證、信用卡號打錯一碼也遮，統一編號不再認得")
        probes = [SAMPLES["ubn"], *(_TYPO_SAMPLES[t] for t in ("tw_id", "arc_id", "card_number"))]
        changes.append(_effect_change(old, new, text, probes))
    return changes


def _sensitive_toggle_text(h: _Hint) -> str:
    if h.mode == "typo":
        return "要遮：前面寫「{name}」（打錯也遮）"
    return "要遮：欄位名稱「{name}」當成" + _type_label(h.type).replace("{", "{{").replace("}", "}}")


def describe_changes(old: Config, new: Config) -> list[Change]:
    """把 old → new 的差別寫成白話；會讓號碼原樣出現的（exposes）排前面並附合成的例子。"""
    changes = [
        *_builtin_changes(old, new),
        *_custom_changes(old, new),
        *_toggle_changes(old, new, _sensitive_words(old), _sensitive_words(new), lambda h: h.paused,
                         _sensitive_toggle_text, False, lambda h: h.before),
        *_toggle_changes(old, new, _not_sensitive_words(old), _not_sensitive_words(new), lambda v: v[1],
                         "不要遮：前面寫「{name}」", True, lambda v: _hint_before(v[0], _NOT_MASK_SAMPLE)),
        *_toggle_changes(old, new, _fields(old), _fields(new), lambda v: v[1],
                         "不要遮：整個欄位 {name} 不檢查", True, lambda v: f"{v[0]}={_NOT_MASK_SAMPLE}"),
        *_toggle_changes(old, new, {v: (v,) for v in old.allow_values}, {v: (v,) for v in new.allow_values},
                         lambda v: False, "不要遮：號碼 {name}", True, lambda v: v[0]),
        *_hint_type_changes(old, new),
        *_pattern_changes(old, new),
        *_detection_changes(old, new),
    ]
    return sorted(changes, key=lambda ch: not ch.exposes)
