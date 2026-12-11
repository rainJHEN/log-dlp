"""保留註解地修改設定檔：每種畫面上的改動（op）套用到 YAML 文字，並附一句白話摘要。

用 ruamel.yaml 的 round-trip 模式改內容；沒改到的行再從原文逐字搬回（ruamel 會把 `tw_id:   hmac`
這種對齊用的空白壓掉），所以人工寫的註解、空行、對齊與 flow 風格的 `[rid, trace_id]` 都留著。
使用者打的字（詞、欄位、號碼、名稱、例子…）一律加引號寫入，避免閘門用的 pyyaml（YAML 1.1）讀成別的結構或型別。
"""
import difflib
import io
import re
from collections import Counter
from typing import Any, Callable, Mapping

import yaml
from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.error import YAMLError as RuamelYAMLError
from ruamel.yaml.scalarstring import DoubleQuotedScalarString, SingleQuotedScalarString

from ..config import (ACTIONS, BUILTIN_DEFAULTS, BUILTIN_PREFIXES, KEEP_ENDS_MAX, PREFIX_RE, ConfigError,
                      parse_config)
from ..detector.builtin import KEYWORD_WORDS
from ..detector.context import DEFAULT_NOT_SENSITIVE, DEFAULT_SENSITIVE, field_key, normalize_key
from .view import ACTION_LABELS, DEFAULT_ALLOW_FIELDS, SECRET_TYPES, TYPE_LABELS

# 內建的詞：上下文提示詞加上內建欄位名稱（password、api_key…），都只能暫停、不能刪，也不能再加一次
_BUILTIN_HINTS = {normalize_key(w): w for w in (*DEFAULT_SENSITIVE, *DEFAULT_NOT_SENSITIVE, *KEYWORD_WORDS)}
_HINT_KINDS = ("not_sensitive", "sensitive")
_RULE_KEYS = ("name", "pattern", "field", "action", "prefix", "front", "back", "char", "description", "examples",
              "counter_examples")
_PREFIX_CHARS = re.compile(r"[A-Z0-9_]*_")


class EditError(ValueError):
    """op 不合法；訊息是給使用者看的白話。"""


# ---- 共用小工具 ------------------------------------------------------------

def _lit(value: str) -> str:
    """使用者打的字一律加引號寫入：不加引號時，YAML 1.1（閘門用的 pyyaml）會把 `?`、`on`、`a: b`
    這類字讀成別的結構或型別。含換行或不可列印字元時用雙引號（可跳脫），其餘用單引號。"""
    if value.isprintable():
        return SingleQuotedScalarString(value)
    return DoubleQuotedScalarString(value)


def _text(op: Mapping, key: str, what: str) -> str:
    value = op.get(key)
    if not isinstance(value, str) or not value.strip():
        raise EditError(f"請填寫{what}")
    return value.strip()


def _section(parent: CommentedMap, key: str) -> CommentedMap:
    value = parent.get(key)
    if value is None:
        value = CommentedMap()
        parent[key] = value
    elif not isinstance(value, CommentedMap):
        raise ConfigError(f"{key} 必須是 mapping")
    return value


def _flow_if_empty(node):
    """原本寫成 `[]`／`{}` 或新建的容器維持一行的 flow 寫法，不讓後面的註解被擠開。"""
    if not node and node.fa.flow_style() is None:
        node.fa.set_flow_style()
    return node


def _seq(parent: CommentedMap, key: str, default: tuple[str, ...] = ()) -> CommentedSeq:
    value = parent.get(key)
    if value is None:
        value = CommentedSeq(default)
        value.fa.set_flow_style()
        parent[key] = value
    elif not isinstance(value, CommentedSeq):
        raise ConfigError(f"{key} 必須是清單")
    return _flow_if_empty(value)


def _map(parent: CommentedMap, key: str) -> CommentedMap:
    value = parent.get(key)
    if value is None:
        value = CommentedMap()
        parent[key] = value
    elif not isinstance(value, CommentedMap):
        raise ConfigError(f"{key} 必須是 mapping")
    return _flow_if_empty(value)


def _index(seq, match: Callable[[Any], bool]) -> int | None:
    return next((i for i, v in enumerate(seq) if match(v)), None)


def _keep_ends(op: Mapping) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in ("front", "back"):
        value = op.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= KEEP_ENDS_MAX:
            raise EditError(f"自訂遮法的保留碼數必須是 0 到 {KEEP_ENDS_MAX} 的整數")
        out[key] = value
    char = op.get("char")
    if char is not None:
        if not isinstance(char, str) or len(char) != 1:
            raise EditError("遮蓋字元必須是一個字")
        if char != "*":
            out["char"] = _lit(char)
    return out


def _action(op: Mapping) -> str:
    action = op.get("action")
    if not isinstance(action, str) or action not in ACTIONS:
        raise EditError("沒有這種遮法")
    if action == "off":
        raise EditError("要停用請改用「暫停」")
    return action


def _action_phrase(action: str, ends: Mapping[str, Any]) -> str:
    if action == "keep_ends":
        return f"自訂（保留前 {ends['front']}、後 {ends['back']} 碼）"
    if action == "hmac":
        return "假名化"
    return ACTION_LABELS[action]


# ---- 內建號碼類型 ----------------------------------------------------------

def _builtin_type(op: Mapping) -> str:
    name = op.get("type")
    if not isinstance(name, str) or name not in BUILTIN_DEFAULTS:
        raise EditError("沒有這種內建號碼類型")
    return name


def _put_builtin(builtin: CommentedMap, name: str, value: Any) -> None:
    """新加的類型照內建順序插在後面那個類型之前；插在最後會被前一個類型的尾端註解與空行隔開。"""
    if name in builtin:
        builtin[name] = value
        return
    order = list(BUILTIN_DEFAULTS)
    later = [i for i, key in enumerate(builtin) if key in order and order.index(key) > order.index(name)]
    builtin.insert(later[0] if later else len(builtin), name, value)


def _is_paused(value: Any) -> bool:
    return isinstance(value, CommentedMap) and value.get("paused") is True


def _set_builtin(root: CommentedMap, op: Mapping) -> str:
    name, action = _builtin_type(op), _action(op)
    if op.get("prefix") is not None:
        raise EditError("內建號碼類型的前綴是固定的，不能改")
    if action == "hmac" and name in SECRET_TYPES:  # 設定檔裡已經寫 hmac 的照樣能讀，只是畫面不能改成這樣
        raise EditError("這一類是祕密，不能換成代號")
    ends = _keep_ends(op) if action == "keep_ends" else {}
    builtin = _section(root, "builtin")
    current = builtin.get(name)
    if isinstance(current, CommentedMap):
        current["action"] = action
        for key in ("front", "back", "char"):
            if key not in ends and key in current:
                del current[key]
        current.update(ends)
    elif ends:
        node = CommentedMap([("action", action), *ends.items()])
        node.fa.set_flow_style()
        _put_builtin(builtin, name, node)
    else:
        _put_builtin(builtin, name, action)
    return f"{TYPE_LABELS[name]}改成{_action_phrase(action, ends)}"


def _pause_builtin(root: CommentedMap, op: Mapping) -> str:
    name = _builtin_type(op)
    builtin = _section(root, "builtin")
    current = builtin.get(name, BUILTIN_DEFAULTS[name])
    action = current.get("action") if isinstance(current, CommentedMap) else current
    if _is_paused(current):
        raise EditError("這個類型已經暫停了")
    if action is False or action == "off":
        raise EditError("這個類型目前已關閉，不需要暫停")
    if isinstance(current, CommentedMap) and "paused" in current:
        current["paused"] = True
    elif isinstance(current, CommentedMap):
        current.insert(list(current).index("action") + 1, "paused", True)
    else:
        node = CommentedMap([("action", current), ("paused", True)])
        node.fa.set_flow_style()
        _put_builtin(builtin, name, node)
    return f"暫停：{TYPE_LABELS[name]}"


def _resume_builtin(root: CommentedMap, op: Mapping) -> str:
    name = _builtin_type(op)
    builtin = _section(root, "builtin")
    current = builtin.get(name)
    if not _is_paused(current):
        raise EditError("這個類型沒有暫停")
    del current["paused"]
    if list(current) == ["action"] and current["action"] != "keep_ends":
        builtin[name] = current["action"]
    return f"恢復：{TYPE_LABELS[name]}"


# ---- 自訂號碼 --------------------------------------------------------------

def _custom_list(root: CommentedMap) -> CommentedSeq:
    seq = root.get("custom")
    if seq is None:
        seq = CommentedSeq()
        root["custom"] = seq
    elif not isinstance(seq, CommentedSeq):
        raise ConfigError("custom 必須是清單")
    if not seq:
        seq.fa.set_block_style()
    return seq


def _rule_name(rule: Any) -> Any:
    return rule.get("name") if isinstance(rule, Mapping) else None


def _str_list(op: Mapping, key: str) -> CommentedSeq | None:
    value = op.get(key)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise EditError("例子格式不正確")
    return CommentedSeq(_lit(v) for v in value) if value else None


def _prefix(op: Mapping, seq: CommentedSeq, skip: int | None) -> str:
    """假名化的前綴：必填、格式對、不和內建類型或其他自訂規則的前綴重複（代號才不會混在一起）。"""
    prefix = op.get("prefix")
    if prefix is None or prefix == "":
        raise EditError("選了假名化，要填前綴（例如 NHI_）")
    if not isinstance(prefix, str) or not _PREFIX_CHARS.fullmatch(prefix):
        raise EditError("前綴只能用大寫英文、數字和底線，而且要以底線結尾")
    if not PREFIX_RE.fullmatch(prefix):
        raise EditError("前綴要 2 到 12 個字")
    others = [r.get("prefix") for i, r in enumerate(seq) if i != skip and isinstance(r, Mapping)]
    if prefix in BUILTIN_PREFIXES.values() or prefix in others:
        raise EditError("這個前綴已經有其他號碼在用，請換一個")
    return prefix


def _build_rule(op: Mapping, seq: CommentedSeq, skip: int | None) -> tuple[str, list[tuple[str, Any]], dict]:
    name = _text(op, "name", "名稱")
    if name in BUILTIN_DEFAULTS:
        raise EditError("名稱不能和內建的號碼類型相同")
    if any(_rule_name(r) == name for i, r in enumerate(seq) if i != skip):
        raise EditError("已經有同名的規則，請換一個名稱")
    action = _action(op)
    if action == "hmac" and ":" in name:  # 代號用「名稱:號碼」算，名稱含冒號會讓不同組合撞在一起
        raise EditError("選了假名化的規則，名稱不能有冒號（:）")
    prefix = _prefix(op, seq, skip) if action == "hmac" else None
    ends = _keep_ends(op) if action == "keep_ends" else {}
    pattern, fld = op.get("pattern"), op.get("field")
    if (pattern is None) == (fld is None):
        raise EditError("請填寫怎麼認出這種號碼")
    pairs: list[tuple[str, Any]] = [("name", _lit(name))]
    if pattern is not None:
        if not isinstance(pattern, str) or not pattern:
            raise EditError("請填寫怎麼認出這種號碼")
        try:
            re.compile(pattern)
        except (re.error, OverflowError, RecursionError):
            raise EditError("認號碼的規則寫法有誤") from None
        pairs.append(("pattern", _lit(pattern)))
    else:
        pairs.append(("field", _lit(_text(op, "field", "欄位名稱"))))
    pairs.append(("action", action))
    if prefix is not None:
        pairs.append(("prefix", _lit(prefix)))
    pairs.extend(ends.items())
    description = op.get("description")
    if description is not None and not isinstance(description, str):
        raise EditError("說明格式不正確")
    if description and description.strip():
        pairs.append(("description", _lit(description.strip())))
    for key in ("examples", "counter_examples"):
        values = _str_list(op, key)
        if values is not None:
            pairs.append((key, values))
    return name, pairs, ends


def _add_custom(root: CommentedMap, op: Mapping) -> str:
    seq = _custom_list(root)
    name, pairs, ends = _build_rule(op, seq, None)
    seq.append(CommentedMap(pairs))
    new = dict(pairs)
    if new["action"] == "hmac":
        return f"新增要遮：{name}（假名化，前綴 {new['prefix']}）"
    suffix = f"（保留前 {ends['front']}、後 {ends['back']} 碼）" if ends else ""
    return f"新增要遮：{name}{suffix}"


def _find_custom(seq: CommentedSeq, op: Mapping, key: str) -> int:
    name = op.get(key)
    if isinstance(name, str) and name in BUILTIN_DEFAULTS:
        raise EditError("內建的號碼類型不能刪除或改名，只能暫停")
    i = _index(seq, lambda r: isinstance(name, str) and _rule_name(r) == name)
    if i is None:
        raise EditError("找不到這條自訂規則，可能已被刪除，請重新整理")
    return i


def _update_custom(root: CommentedMap, op: Mapping) -> str:
    seq = _custom_list(root)
    i = _find_custom(seq, op, "old_name")
    name, pairs, _ = _build_rule(op, seq, i)
    rule, new = seq[i], dict(pairs)
    old = _rule_name(rule)
    # 代號用規則名稱與前綴算：假名化的規則改名或改前綴後，同一個號碼會換成另一個代號
    recoded = (rule.get("action") == new["action"] == "hmac"
               and (old != name or rule.get("prefix") != new["prefix"]))
    for key in _RULE_KEYS:
        if key in rule and key not in new:
            del rule[key]
    rule.update(new)
    if old != name and not _has_rule(seq, old):  # 提示詞跟著改指新名稱，否則設定檔會指向不存在的類型
        sensitive, words = _hint_words_of(root, old)
        for w in words:
            sensitive[w] = _lit(name)
    return f"修改要遮：{name}{'（改名或改前綴後代號會不同）' if recoded else ''}"


def _delete_custom(root: CommentedMap, op: Mapping) -> str:
    seq = _custom_list(root)
    i = _find_custom(seq, op, "name")
    name = _rule_name(seq[i])
    del seq[i]
    if _has_rule(seq, name):  # 舊設定檔可能有同名規則：還有同名的留著，詞就不動
        return f"刪除：{name}"
    sensitive, words = _hint_words_of(root, name)
    for w in words:
        del sensitive[w]
    return f"刪除：{name}（連同 {len(words)} 個詞）" if words else f"刪除：{name}"


def _has_rule(seq: CommentedSeq, name: Any) -> bool:
    return any(_rule_name(r) == name for r in seq)


def _hint_words_of(root: CommentedMap, name: Any) -> tuple[Any, list[Any]]:
    """回傳（context.sensitive, 其中指向 name 這個類型的詞）；沒有 sensitive 時是（None, []）。"""
    context = root.get("context")
    sensitive = context.get("sensitive") if isinstance(context, CommentedMap) else None
    if not isinstance(sensitive, CommentedMap):
        return None, []
    return sensitive, [w for w, t in sensitive.items() if t == name]


# ---- 前面寫的詞（上下文提示）-----------------------------------------------

def _hint_kind(op: Mapping) -> str:
    kind = op.get("kind")
    if kind not in _HINT_KINDS:
        raise EditError("請選擇要遮或不要遮")
    return kind


def _hint_word(op: Mapping) -> tuple[str, str]:
    word = _text(op, "word", "詞")
    key = normalize_key(word)
    if not key:
        raise EditError("請填寫詞")
    return word, key


def _same_word(key: str) -> Callable[[Any], bool]:
    return lambda w: isinstance(w, str) and normalize_key(w) == key


def _add_hint(root: CommentedMap, op: Mapping) -> str:
    kind = _hint_kind(op)
    word, key = _hint_word(op)
    if kind == "sensitive":
        t = op.get("type")
        custom = root.get("custom")
        customs = {_rule_name(r) for r in custom} if isinstance(custom, list) else set()
        if not isinstance(t, str) or (t not in BUILTIN_DEFAULTS and t not in customs):
            raise EditError("請選擇對應的號碼類型")
    context = _section(root, "context")
    # 與設定檢查重複用同一個鍵（field_key，整個轉小寫）：ＰＩＮ碼 與 ｐｉｎ碼 算同一個詞
    existing = {field_key(w) for w in (*_BUILTIN_HINTS, *(context.get("not_sensitive") or ()),
                                       *(context.get("sensitive") or ())) if isinstance(w, str)}
    if field_key(word) in existing:
        raise EditError("這個詞已經有了")
    if kind == "sensitive":
        _map(context, "sensitive")[_lit(word)] = op["type"]
        return f"新增要遮：前面寫「{word}」（打錯也遮）"
    _seq(context, "not_sensitive").append(_lit(word))
    return f"新增不要遮：前面寫「{word}」"


def _delete_hint(root: CommentedMap, op: Mapping) -> str:
    kind = _hint_kind(op)
    word, key = _hint_word(op)
    if key in _BUILTIN_HINTS:
        raise EditError("內建的詞不能刪除，只能暫停")
    context = _section(root, "context")
    if kind == "sensitive":
        words = _map(context, "sensitive")
        found = [w for w in words if _same_word(key)(w)]
        if not found:
            raise EditError("找不到這個詞，可能已被刪除，請重新整理")
        for w in found:
            del words[w]
    else:
        words = _seq(context, "not_sensitive")
        if _index(words, _same_word(key)) is None:
            raise EditError("找不到這個詞，可能已被刪除，請重新整理")
        while (i := _index(words, _same_word(key))) is not None:
            del words[i]
    return f"刪除：前面寫「{word}」"


def _builtin_hint(op: Mapping) -> tuple[str, str]:
    word, key = _hint_word(op)
    if key not in _BUILTIN_HINTS:
        raise EditError("只有內建的詞可以暫停；自己加的詞請直接刪除")
    return word, key


def _pause_hint(root: CommentedMap, op: Mapping) -> str:
    word, key = _builtin_hint(op)
    disable = _seq(_section(root, "context"), "disable")
    if _index(disable, _same_word(key)) is not None:
        raise EditError("這個詞已經暫停了")
    disable.append(_BUILTIN_HINTS[key])  # 內建詞是固定的字，不需加引號
    return f"暫停：前面寫「{word}」"


def _resume_hint(root: CommentedMap, op: Mapping) -> str:
    word, key = _builtin_hint(op)
    disable = _seq(_section(root, "context"), "disable")
    if _index(disable, _same_word(key)) is None:
        raise EditError("這個詞沒有暫停")
    while (i := _index(disable, _same_word(key))) is not None:
        del disable[i]
    return f"恢復：前面寫「{word}」"


# ---- 白名單：整個欄位、指定號碼 ---------------------------------------------

def _same_field(field: str) -> Callable[[Any], bool]:
    return lambda f: isinstance(f, str) and f.lower() == field.lower()


def _allow_lists(root: CommentedMap) -> tuple[CommentedSeq, CommentedSeq]:
    allow = _section(root, "allowlist")
    return _seq(allow, "fields", DEFAULT_ALLOW_FIELDS), _seq(allow, "paused_fields")


def _add_allow_field(root: CommentedMap, op: Mapping) -> str:
    field = _text(op, "field", "欄位名稱")
    fields, paused = _allow_lists(root)
    if any(_index(s, _same_field(field)) is not None for s in (fields, paused)):
        raise EditError("這個欄位已經在清單裡了")
    fields.append(_lit(field))
    return f"新增不要遮：整個欄位 {field} 不檢查"


def _delete_allow_field(root: CommentedMap, op: Mapping) -> str:
    field = _text(op, "field", "欄位名稱")
    if field.lower() in DEFAULT_ALLOW_FIELDS:
        raise EditError("內建的欄位不能刪除，只能暫停")
    found = False
    for seq in _allow_lists(root):
        while (i := _index(seq, _same_field(field))) is not None:
            del seq[i]
            found = True
    if not found:
        raise EditError("找不到這個欄位，可能已被刪除，請重新整理")
    return f"刪除：整個欄位 {field} 不檢查"


def _move_field(root: CommentedMap, op: Mapping, pause: bool) -> str:
    field = _text(op, "field", "欄位名稱")
    fields, paused = _allow_lists(root)
    src, dst = (fields, paused) if pause else (paused, fields)
    i = _index(src, _same_field(field))
    if i is None:
        raise EditError("這個欄位沒有在使用中" if pause else "這個欄位沒有暫停")
    stored = src[i]
    while (i := _index(src, _same_field(field))) is not None:
        del src[i]
    if _index(dst, _same_field(field)) is None:
        dst.append(_lit(stored) if isinstance(stored, str) else stored)  # 從 block 搬進 flow 清單也要加引號
    return f"{'暫停' if pause else '恢復'}：整個欄位 {field} 不檢查"


def _allow_value(op: Mapping) -> str:
    value = op.get("value")
    if not isinstance(value, str) or not value.strip():
        raise EditError("請填寫號碼")
    return value


def _add_allow_value(root: CommentedMap, op: Mapping) -> str:
    value = _allow_value(op)
    values = _seq(_section(root, "allowlist"), "values")
    if value in values:
        raise EditError("這個號碼已經在清單裡了")
    values.append(_lit(value))
    return "新增不要遮：1 個指定號碼"


def _delete_allow_value(root: CommentedMap, op: Mapping) -> str:
    value = _allow_value(op)
    values = _seq(_section(root, "allowlist"), "values")
    if value not in values:
        raise EditError("找不到這個號碼，可能已被刪除，請重新整理")
    while value in values:
        values.remove(value)
    return "刪除：1 個指定號碼"


_OPS: dict[str, Callable[[CommentedMap, Mapping], str]] = {
    "set_builtin": _set_builtin,
    "pause_builtin": _pause_builtin,
    "resume_builtin": _resume_builtin,
    "add_custom": _add_custom,
    "update_custom": _update_custom,
    "delete_custom": _delete_custom,
    "add_hint": _add_hint,
    "delete_hint": _delete_hint,
    "pause_hint": _pause_hint,
    "resume_hint": _resume_hint,
    "add_allow_field": _add_allow_field,
    "delete_allow_field": _delete_allow_field,
    "pause_allow_field": lambda root, op: _move_field(root, op, True),
    "resume_allow_field": lambda root, op: _move_field(root, op, False),
    "add_allow_value": _add_allow_value,
    "delete_allow_value": _delete_allow_value,
}


# ---- 讀寫與合併 ------------------------------------------------------------

def _yaml() -> YAML:
    y = YAML(typ="rt")
    y.preserve_quotes = True
    y.indent(mapping=2, sequence=4, offset=2)
    y.width = 4096  # 不自動折行：flow 清單與長字串維持一行
    return y


def _dump(y: YAML, data: Any) -> str:
    buf = io.StringIO()
    y.dump(data, buf)
    return buf.getvalue()


def _load_same(a: str, b: str) -> bool:
    try:
        return yaml.safe_load(a) == yaml.safe_load(b)
    except (yaml.YAMLError, RecursionError):
        return False


def _is_filler(line: str) -> bool:
    stripped = line.strip()
    return not stripped or stripped.startswith("#")


# 「鍵:值  # 註解」一行：值與註解裡都沒有引號或 #，才拿來對齊（避免動到字串內容）
_KV_LINE = re.compile(r"^(?P<indent> *)(?P<key>[A-Za-z0-9_]+):(?P<gap> +)(?P<value>[^\s#'\"][^#'\"]*?)"
                      r"(?:(?P<pad> +)(?P<comment>#.*))?$")


_NEIGHBOURS = 2  # 往上、往下各看幾行同一層的「鍵: 值」


def _neighbours(lines: list[str], i: int, indent: str, rewritten: set[int]) -> list[re.Match]:
    """同一層、沒被改到的「鍵: 值」行，往上往下各最多 _NEIGHBOURS 行；碰到縮排比較淺的行（換區塊）就停。"""
    found: list[re.Match] = []
    for step in (-1, 1):
        j, taken = i + step, 0
        while 0 <= j < len(lines) and taken < _NEIGHBOURS:
            line = lines[j]
            j += step
            if _is_filler(line):
                continue
            if len(line) - len(line.lstrip(" ")) < len(indent):
                break
            n = _KV_LINE.match(line)
            if j - step in rewritten or not n or n["indent"] != indent:
                continue
            found.append(n)
            taken += 1
    return found


def _common_column(columns: list[int]) -> int | None:
    """至少兩行用同一欄才算「刻意對齊」；鍵長短不一、只隔一個空白的寫法不算。"""
    if not columns:
        return None
    col, count = Counter(columns).most_common(1)[0]
    return col if count >= 2 else None


def _align_like_neighbours(lines: list[str], i: int, rewritten: set[int]) -> str:
    """重新輸出的一行照同一層相鄰、沒被改到的行對齊：值從同一欄開始、註解也在同一欄；放不下就只隔一個空白。

    ruamel 輸出「鍵: 值」只留一個空白，原檔用空白對齊的欄位會跑掉（例如暫停再恢復某個類型後整行縮在一起）。
    鄰近的行沒有對齊（例如鍵長短不一、各自只隔一個空白）就照 ruamel 的輸出。"""
    m = _KV_LINE.match(lines[i])
    if not m:
        return lines[i]
    near = _neighbours(lines, i, m["indent"], rewritten)
    value_col = _common_column([len(n["indent"]) + len(n["key"]) + 1 + len(n["gap"]) for n in near])
    if value_col is None:
        return lines[i]
    head = f"{m['indent']}{m['key']}:"
    line = head + " " * max(1, value_col - len(head)) + m["value"]
    if m["comment"]:
        comment_col = _common_column([len(n.string) - len(n["comment"]) for n in near if n["comment"]])
        gap = comment_col - len(line) if comment_col is not None else len(m["pad"])
        line += " " * max(1, gap) + m["comment"]
    return line


def _merge(original: str, baseline: str, modified: str) -> str:
    """沒改到的行用原文：比對「原文重新輸出」與「改後輸出」，相同的行換回原文那一行。

    ruamel 把整行註解掛在前一個項目上，刪掉該項目時註解會跟著消失；被拿掉的範圍裡，
    改後輸出已經沒有的整行註解與空行照原文留下。合併結果的內容若與改後輸出不同
    （例如多行字串裡有 # 開頭的行），或原文與重新輸出的行數不同（極少見的寫法）而無法逐行對應，
    就直接用改後輸出。"""
    nl = "\r\n" if "\r\n" in original else "\n"
    orig, base, mod = original.splitlines(), baseline.splitlines(), modified.splitlines()
    plain = nl.join(mod) + nl
    if len(orig) != len(base):
        return plain
    lost = Counter(line for line in base if _is_filler(line))
    lost.subtract(line for line in mod if _is_filler(line))
    out: list[str] = []
    rewritten: list[int] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, base, mod, autojunk=False).get_opcodes():
        if tag == "equal":
            out.extend(orig[i1:i2])
            continue
        rewritten.extend(range(len(out), len(out) + j2 - j1))
        out.extend(mod[j1:j2])
        for i in range(i1, i2):
            if lost[base[i]] > 0:
                lost[base[i]] -= 1
                out.append(orig[i])
    for i in rewritten:
        out[i] = _align_like_neighbours(out, i, set(rewritten))
    merged = nl.join(out) + nl
    return merged if _load_same(merged, plain) else plain


def apply_edit(text: str, op: Mapping[str, Any]) -> tuple[str, str]:
    """把一個 op 套用到設定檔文字，回傳（新文字, 白話摘要）。

    op 不合法丟 EditError（訊息給使用者看）；原文讀不懂或結果不是有效設定丟 ConfigError。"""
    if not isinstance(op, Mapping):
        raise EditError("改動內容不正確，請重新整理再試")
    kind = op.get("op")
    handler = _OPS.get(kind) if isinstance(kind, str) else None
    if handler is None:
        raise EditError("不支援這種改動，請重新整理再試")
    y = _yaml()
    try:
        data = y.load(text)
    except (RuamelYAMLError, RecursionError):
        raise ConfigError("設定檔無法解析") from None
    if data is None:
        data = CommentedMap()
    elif not isinstance(data, CommentedMap):
        raise ConfigError("設定檔最上層必須是 mapping")
    baseline = _dump(y, data)
    summary = handler(data, op)
    new_text = _merge(text, baseline, _dump(y, data))
    parse_config(new_text, env={})
    return new_text, summary
