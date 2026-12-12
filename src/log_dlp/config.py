import hashlib
import ipaddress
import logging
import os
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Mapping

import yaml

from log_dlp.detector.builtin import KEYWORD_WORDS
from log_dlp.detector.context import (CONTEXT_TYPES, DEFAULT_NOT_SENSITIVE, DEFAULT_SENSITIVE, ContextRules,
                                      build_rules, field_key, normalize_key)

log = logging.getLogger("dlp")

ACTIONS = frozenset({"drop", "mask", "mask_phone", "mask_email", "keep_last4", "hmac", "report", "off", "keep_ends"})

BUILTIN_DEFAULTS: dict[str, str] = {
    "tw_id": "hmac", "arc_id": "hmac", "phone": "mask_phone", "email": "mask_email",
    "card_number": "keep_last4", "cvv": "drop", "password": "drop", "api_key": "drop",
    "jwt": "drop", "ip": "report", "ubn": "report",
}

_PREFIX_OVERRIDES = {"tw_id": "ID_", "arc_id": "ARC_", "card_number": "CARD_", "phone": "PHONE_"}
# 假名化代號的前綴；內建類型固定，設定檔不能改
BUILTIN_PREFIXES: dict[str, str] = {t: _PREFIX_OVERRIDES.get(t, t.upper() + "_") for t in BUILTIN_DEFAULTS}
PREFIX_RE = re.compile(r"[A-Z0-9_]{1,11}_")  # 以 fullmatch 使用：大寫英數字與底線、以底線結尾、2–12 字
PEPPER_MIN_LEN = 32

DEFAULT_ADMIN_ALLOW_FROM: tuple[str, ...] = ("127.0.0.1", "::1")
# 閘門頁上方外部連結的預設網址（跟 docker-compose 的埠一致；走通道時在設定檔改成當天的網址）
DEFAULT_ADMIN_SITE_URL = "http://localhost:8000/"
DEFAULT_ADMIN_KIBANA_URL = "http://127.0.0.1:5601/"

KEEP_ENDS_MAX = 50


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class KeepEnds:
    front: int
    back: int
    char: str = "*"


@dataclass(frozen=True)
class CustomRule:
    name: str
    action: str
    pattern: re.Pattern | None
    field: str | None
    description: str | None = None
    examples: tuple[str, ...] = ()
    counter_examples: tuple[str, ...] = ()
    prefix: str | None = None


@dataclass(frozen=True)
class Config:
    message_key: str
    es_url: str
    es_index: str
    es_username: str | None
    es_password_env: str | None
    es_api_key_env: str | None
    es_ca_cert: str | None
    archive_enabled: bool
    archive_dir: str
    pepper_env: str
    archive_key_env: str
    builtin: dict[str, str]
    custom: tuple[CustomRule, ...]
    allow_fields: frozenset[str]
    allow_patterns: tuple[re.Pattern, ...]
    version: str
    checksum: bool = True
    context: ContextRules = field(default_factory=build_rules)
    pepper: str | None = field(default=None, repr=False, compare=False)
    keep_ends: dict[str, KeepEnds] = field(default_factory=dict)
    builtin_paused: dict[str, str] = field(default_factory=dict)
    allow_values: tuple[str, ...] = ()
    allow_paused_fields: tuple[str, ...] = ()
    admin_enabled: bool = True
    admin_allow_from: tuple[str, ...] = DEFAULT_ADMIN_ALLOW_FROM
    admin_host_names: tuple[str, ...] = ()
    admin_trusted_proxies: tuple[str, ...] = ()   # 來源在這裡的連線才相信 X-Forwarded-Proto
    admin_site_url: str = DEFAULT_ADMIN_SITE_URL       # 閘門頁上方「報名網站」連到哪
    admin_kibana_url: str = DEFAULT_ADMIN_KIBANA_URL   # 閘門頁上方「Kibana」連到哪
    hmac_prefix: dict[str, str] = field(default_factory=lambda: dict(BUILTIN_PREFIXES))
    admin_lookup_enabled: bool = True
    archive_signing_key_env: str = "ARCHIVE_SIGNING_KEY"


def _section(data: Mapping, key: str, where: str | None = None) -> Mapping:
    value = data.get(key)
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ConfigError(f"{where or key} 必須是 mapping")
    return value


def _opt_str(sec: Mapping, key: str, where: str) -> str | None:
    value = sec.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ConfigError(f"{where}.{key} 必須是字串")
    return value


def _req_str(sec: Mapping, key: str, where: str, default: str, *, allow_empty: bool = False) -> str:
    """必填字串：null 沿用預設值，空字串視為設定錯誤。"""
    value = _opt_str(sec, key, where)
    if value is None:
        return default
    if not value and not allow_empty:
        raise ConfigError(f"{where}.{key} 不得為空字串")
    return value


def _compile(pattern: Any, where: str) -> re.Pattern:
    if not isinstance(pattern, str):
        raise ConfigError(f"{where} 必須是字串")
    try:
        return re.compile(pattern)
    except re.error as e:
        raise ConfigError(f"{where} 不是有效的正規表示式：{e.msg}") from None
    except (OverflowError, RecursionError):
        raise ConfigError(f"{where} 不是有效的正規表示式：過大或過深") from None


def _parse_keep_ends(sec: Mapping, where: str) -> KeepEnds:
    """keep_ends 的參數：front、back 為 0–50 的整數（bool 不算），char 為單一字元（省略為 *）。"""
    nums = []
    for key in ("front", "back"):
        value = sec.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= KEEP_ENDS_MAX:
            raise ConfigError(f"{where}.{key} 必須是 0–{KEEP_ENDS_MAX} 的整數")
        nums.append(value)
    char = sec.get("char")
    if char is None:
        char = "*"
    elif not isinstance(char, str) or len(char) != 1:
        raise ConfigError(f"{where}.char 必須是一個字元")
    return KeepEnds(nums[0], nums[1], char)


def _parse_custom(items: Any) -> tuple[tuple[CustomRule, ...], dict[str, KeepEnds]]:
    if items is None:
        return (), {}
    if not isinstance(items, list):
        raise ConfigError("custom 必須是清單")
    rules = []
    keep_ends: dict[str, KeepEnds] = {}
    used_prefixes = set(BUILTIN_PREFIXES.values())
    for i, item in enumerate(items):
        where = f"custom[{i}]"
        if not isinstance(item, Mapping):
            raise ConfigError(f"{where} 必須是 mapping")
        name, action = item.get("name"), item.get("action")
        if not isinstance(name, str) or not name:
            raise ConfigError(f"{where} 缺少 name")
        if name in BUILTIN_DEFAULTS:
            raise ConfigError(f"{where} 的 name 不得與內建類型同名")
        if not isinstance(action, str) or action not in ACTIONS or action == "off":
            raise ConfigError(f"{where}（{name}）的 action 無效；custom 不可用 off 與未知值")
        if action == "keep_ends":
            keep_ends[name] = _parse_keep_ends(item, where)
        description = _opt_str(item, "description", where)
        examples = _str_list(item, "examples", where)
        counter_examples = _str_list(item, "counter_examples", where)
        prefix = item.get("prefix")
        if prefix is None:
            if action == "hmac":  # v0.4.0 的設定檔可以沒有前綴：照常載入，遮罩時退回整段遮掉
                log.warning("%s（%s）選了假名化但沒有前綴，暫以整段遮掉代替", where, name)
        else:
            # 不是 hmac 也檢查格式，避免日後改成 hmac 時才出錯
            if not isinstance(prefix, str) or not PREFIX_RE.fullmatch(prefix):
                raise ConfigError(f"{where}（{name}）的 prefix 必須是 2–12 字的大寫英數字或底線，並以底線結尾")
            if prefix in used_prefixes:
                raise ConfigError(f"{where}（{name}）的 prefix 與其他類型重複")
            used_prefixes.add(prefix)
        has_pattern, has_field = item.get("pattern") is not None, item.get("field") is not None
        if has_pattern == has_field:
            raise ConfigError(f"{where}（{name}）必須擇一提供 pattern 或 field")
        if has_pattern:
            pattern, fld = _compile(item["pattern"], f"{where}.pattern"), None
        else:
            fld = item["field"]
            if not isinstance(fld, str) or not fld:
                raise ConfigError(f"{where}.field 必須是非空字串")
            pattern, fld = None, fld.lower()
        rules.append(CustomRule(name, action, pattern, fld, description, examples, counter_examples, prefix))
    # 代號用規則名稱算，同名的假名化規則會讓兩種號碼的代號混在一起；其他同名規則照 v0.4.0 載入。
    # 只看有前綴的規則：沒前綴的 hmac 規則等同遮罩、不算代號（v0.4.0 的設定檔照常讀）
    pseudonym_names = {r.name for r in rules if r.prefix is not None}
    seen: set[str] = set()
    for i, rule in enumerate(rules):
        # 代號用「名稱:號碼」算，名稱含冒號會讓不同的名稱與號碼組合撞在一起
        if ":" in rule.name and rule.prefix is not None:
            raise ConfigError(f"custom[{i}]（{rule.name}）是假名化規則，名稱不能含冒號")
        if rule.name in seen and rule.name in pseudonym_names:
            raise ConfigError(f"custom[{i}]（{rule.name}）與其他自訂規則同名，假名化規則的名稱不能重複")
        seen.add(rule.name)
    return tuple(rules), keep_ends


def _str_list(sec: Mapping, key: str, where: str = "context") -> tuple[str, ...]:
    value = sec.get(key)
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}.{key} 必須是字串清單")
    return tuple(value)


def _parse_builtin(data: Mapping) -> tuple[dict[str, str], dict[str, KeepEnds], dict[str, str]]:
    """內建類型：值可寫 action 字串（舊寫法），或 {action, paused, front, back, char}。

    暫停的類型實際 action 為 off，暫停前的 action 記在 builtin_paused 以便恢復。
    """
    builtin = dict(BUILTIN_DEFAULTS)
    keep_ends: dict[str, KeepEnds] = {}
    paused: dict[str, str] = {}
    for name, value in _section(data, "builtin").items():
        if name not in BUILTIN_DEFAULTS:
            raise ConfigError(f"builtin 含未知類型：{name}")
        where = f"builtin.{name}"
        is_paused = False
        if isinstance(value, Mapping):
            action = value.get("action")
            is_paused = value.get("paused")
            if is_paused is None:
                is_paused = False
            elif not isinstance(is_paused, bool):
                raise ConfigError(f"{where}.paused 必須是布林值")
        else:
            action = value
        if action is False:  # YAML 1.1 會把未加引號的 off 解析成 False
            action = "off"
        if not isinstance(action, str) or action not in ACTIONS:
            raise ConfigError(f"{where} 的 action 無效")
        if action == "keep_ends":
            if not isinstance(value, Mapping):
                raise ConfigError(f"{where} 使用 keep_ends 時必須寫成 mapping 並提供 front、back")
            keep_ends[name] = _parse_keep_ends(value, where)
        if is_paused:
            paused[name] = action
            action = "off"
        builtin[name] = action
    return builtin, keep_ends, paused


def _opt_bool(sec: Mapping, key: str, where: str, default: bool) -> bool:
    value = sec.get(key)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ConfigError(f"{where}.{key} 必須是布林值")
    return value


_HOST_NAME = re.compile(r"[A-Za-z0-9.-]+")


def _parse_host_names(adm: Mapping) -> tuple[str, ...]:
    """admin.host_names：除了 IP 與 localhost 之外，同源檢查還接受的內部主機名稱（不含埠號）。"""
    names = _str_list(adm, "host_names", "admin")
    for i, name in enumerate(names):
        if not _HOST_NAME.fullmatch(name):
            raise ConfigError(f"admin.host_names[{i}] 只能有英文字母、數字、- 和 .")
        try:
            ipaddress.ip_address(name)
        except ValueError:
            continue
        raise ConfigError(f"admin.host_names[{i}] 不能是 IP（IP 本來就會通過）")
    return tuple(name.lower() for name in names)


def _parse_networks(adm: Mapping, key: str) -> tuple[str, ...]:
    """admin.allow_from／admin.trusted_proxies：IP 或 CIDR 的清單。"""
    entries = _str_list(adm, key, "admin")
    for i, entry in enumerate(entries):
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError:
            raise ConfigError(f"admin.{key}[{i}] 不是有效的 IP 或 CIDR") from None
    return entries


_LINK_URL = re.compile(r"https?://[^\s/?#]+[^\s]*", re.IGNORECASE)


def _parse_link(adm: Mapping, key: str, default: str) -> str:
    """admin.site_url／admin.kibana_url：閘門頁上方外部連結的網址，只收 http(s):// 開頭、沒有空白的完整網址。"""
    value = adm.get(key)
    if value is None:
        return default
    if not isinstance(value, str) or not _LINK_URL.fullmatch(value):
        raise ConfigError(f"admin.{key} 必須是 http:// 或 https:// 開頭的完整網址")
    return value


def _parse_admin(data: Mapping) -> tuple[bool, tuple[str, ...], bool, tuple[str, ...], tuple[str, ...], str, str]:
    adm = _section(data, "admin")
    enabled = _opt_bool(adm, "enabled", "admin", True)
    lookup_enabled = _opt_bool(adm, "lookup_enabled", "admin", True)
    host_names = _parse_host_names(adm)
    # trusted_proxies：來源在這裡面的連線才相信 X-Forwarded-Proto（放在反向代理後面用）；預設空
    trusted_proxies = _parse_networks(adm, "trusted_proxies")
    allow_from = DEFAULT_ADMIN_ALLOW_FROM if adm.get("allow_from") is None else _parse_networks(adm, "allow_from")
    site_url = _parse_link(adm, "site_url", DEFAULT_ADMIN_SITE_URL)
    kibana_url = _parse_link(adm, "kibana_url", DEFAULT_ADMIN_KIBANA_URL)
    return enabled, allow_from, lookup_enabled, host_names, trusted_proxies, site_url, kibana_url


# 四類在畫面上的名稱（錯誤訊息用；與 admin.view.TYPE_LABELS 一致）
_CONTEXT_LABELS = "身分證、居留證、信用卡號、手機"


def _check_sensitive(sensitive: Mapping[str, str], types: set[str]) -> None:
    """「是個資」提示詞的類型必須存在；內建的詞只能改指四類之一；同一個詞（正規化後）不能寫兩次。"""
    hint_words = {field_key(h) for h in (*DEFAULT_SENSITIVE, *DEFAULT_NOT_SENSITIVE)}
    keyword_words = {field_key(h) for h in KEYWORD_WORDS}
    seen: dict[str, str] = {}
    for word, t in sensitive.items():
        if t not in types:
            raise ConfigError(f"context.sensitive 的「{word}」對應的類型「{t}」不存在")
        # 用欄位名稱型的比對鍵（整個轉小寫）：ＰＩＮ碼 與 ｐｉｎ碼 比對時是同一個詞，也算重複
        k = field_key(word)
        # 內建的詞若改指四類以外的類型，會從原本的規則裡消失（只剩比對欄位名稱），所以不允許
        if t not in CONTEXT_TYPES and (k in hint_words or k in keyword_words):
            what = "內建提示詞" if k in hint_words else "內建欄位名稱"
            raise ConfigError(f"context.sensitive 的「{word}」是{what}，只能指定 {_CONTEXT_LABELS} 其中一類")
        if k in seen:
            raise ConfigError(f"context.sensitive 的「{seen[k]}」與「{word}」視為同一個詞，重複了")
        seen[k] = word


def _parse_context(data: Mapping, types: set[str]) -> ContextRules:
    ctx = _section(data, "context")
    enabled = ctx.get("enabled")
    if enabled is None:
        enabled = True
    elif not isinstance(enabled, bool):
        raise ConfigError("context.enabled 必須是布林值")
    window = ctx.get("window")
    if window is None:
        window = 10
    elif isinstance(window, bool) or not isinstance(window, int) or not 1 <= window <= 50:
        raise ConfigError("context.window 必須是 1–50 的整數")
    sensitive = ctx.get("sensitive")
    if sensitive is None:
        sensitive = {}
    elif not isinstance(sensitive, Mapping) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in sensitive.items()):
        raise ConfigError("context.sensitive 必須是 mapping，詞與類型都要是字串")
    _check_sensitive(sensitive, types)
    not_sensitive = _str_list(ctx, "not_sensitive")
    disable = _str_list(ctx, "disable")
    known = {normalize_key(h) for h in (*DEFAULT_SENSITIVE, *DEFAULT_NOT_SENSITIVE, *KEYWORD_WORDS)}
    unknown = sum(normalize_key(d) not in known for d in disable)
    if unknown:
        log.warning("context.disable 有 %d 個詞不在內建提示中，已忽略", unknown)
    # 0.7.0 起 disable 寫內建欄位名稱會真的暫停（以前忽略）；只報個數，不回顯詞
    off = {normalize_key(d) for d in disable}
    paused = sum(normalize_key(w) in off for w in KEYWORD_WORDS)  # 暫停 api_key 時 apikey 也一起停，兩個都算
    if paused:
        log.warning("context.disable 暫停了 %d 個內建欄位名稱（這些欄位的值不會再遮）", paused)
    return build_rules(enabled=enabled, window=window, add_sensitive=dict(sensitive),
                       add_not_sensitive=not_sensitive, disable=disable)


def _read_pepper(pepper: str | None, pepper_env: str, env: Mapping[str, str] | None) -> str | None:
    """金鑰：參數優先，否則讀環境變數。長度照原樣計算（不去空白），少於 PEPPER_MIN_LEN 視同沒有。"""
    source = "pepper 參數"
    value = pepper
    if not value:
        source = f"環境變數 {pepper_env}"
        value = (os.environ if env is None else env).get(pepper_env)
    if not value:
        return None
    if len(value) < PEPPER_MIN_LEN:
        log.warning("%s 的金鑰少於 %d 字元，視同沒有金鑰（假名化退回遮罩）", source, PEPPER_MIN_LEN)
        return None
    return value


def parse_config(text: str, *, pepper: str | None = None, env: Mapping[str, str] | None = None) -> Config:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        line = f"（第 {mark.line + 1} 行）" if mark else ""
        raise ConfigError(f"YAML 語法錯誤{line}") from None
    except RecursionError:
        raise ConfigError("YAML 巢狀過深") from None
    if data is None:
        data = {}
    if not isinstance(data, Mapping):
        raise ConfigError("設定檔最上層必須是 mapping")

    inp = _section(data, "input")
    out = _section(data, "output")
    w = "output.elasticsearch"
    es = _section(out, "elasticsearch", w)
    arc = _section(out, "archive", "output.archive")
    sec = _section(data, "secrets")
    allow = _section(data, "allowlist")

    username = _opt_str(es, "username", w)
    password_env = _opt_str(es, "password_env", w)
    api_key_env = _opt_str(es, "api_key_env", w)
    if (username is None) != (password_env is None):
        raise ConfigError(f"{w} 的 username 與 password_env 必須同時出現")
    if username is not None and api_key_env is not None:
        raise ConfigError(f"{w} 的帳密與 api_key_env 不得同時出現")

    enabled = arc.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("output.archive.enabled 必須是布林值")

    checksum = _section(data, "detection").get("checksum")
    if checksum is None:
        checksum = True
    elif not isinstance(checksum, bool):
        raise ConfigError("detection.checksum 必須是布林值")

    builtin, builtin_keep_ends, builtin_paused = _parse_builtin(data)
    custom, custom_keep_ends = _parse_custom(data.get("custom"))
    (admin_enabled, admin_allow_from, admin_lookup_enabled, admin_host_names, admin_trusted_proxies,
     admin_site_url, admin_kibana_url) = _parse_admin(data)
    hmac_prefix = {**BUILTIN_PREFIXES, **{r.name: r.prefix for r in custom if r.prefix is not None}}

    fields = allow.get("fields", ["rid", "trace_id"])
    patterns = allow.get("patterns", [])
    if not isinstance(fields, list) or not all(isinstance(f, str) for f in fields):
        raise ConfigError("allowlist.fields 必須是字串清單")
    if not isinstance(patterns, list):
        raise ConfigError("allowlist.patterns 必須是清單")
    paused_fields = _str_list(allow, "paused_fields", "allowlist")
    allow_values = _str_list(allow, "values", "allowlist")
    paused_lower = {f.lower() for f in paused_fields}
    allow_patterns = tuple(_compile(p, f"allowlist.patterns[{i}]") for i, p in enumerate(patterns))
    allow_patterns += tuple(re.compile(re.escape(v)) for v in allow_values)

    pepper_env = _req_str(sec, "pepper_env", "secrets", "DLP_PEPPER")
    return Config(
        message_key=_req_str(inp, "message_key", "input", "log"),
        es_url=_req_str(es, "url", w, "http://elasticsearch:9200"),
        es_index=_req_str(es, "index", w, "logs-redacted"),
        es_username=username,
        es_password_env=password_env,
        es_api_key_env=api_key_env,
        es_ca_cert=_opt_str(es, "ca_cert", w),
        archive_enabled=enabled,
        archive_dir=_req_str(arc, "dir", "output.archive", "/data/archive", allow_empty=True),
        pepper_env=pepper_env,
        archive_key_env=_req_str(sec, "archive_key_env", "secrets", "ARCHIVE_KEY"),
        builtin=builtin,
        custom=custom,
        allow_fields=frozenset(f.lower() for f in fields) - paused_lower,
        allow_patterns=allow_patterns,
        version=hashlib.sha256(text.encode("utf-8")).hexdigest()[:6],
        checksum=checksum,
        context=_parse_context(data, set(BUILTIN_DEFAULTS) | {r.name for r in custom}),
        pepper=_read_pepper(pepper, pepper_env, env),
        keep_ends={**builtin_keep_ends, **custom_keep_ends},
        builtin_paused=builtin_paused,
        allow_values=allow_values,
        allow_paused_fields=paused_fields,
        admin_enabled=admin_enabled,
        admin_allow_from=admin_allow_from,
        admin_host_names=admin_host_names,
        admin_trusted_proxies=admin_trusted_proxies,
        admin_site_url=admin_site_url,
        admin_kibana_url=admin_kibana_url,
        hmac_prefix=hmac_prefix,
        admin_lookup_enabled=admin_lookup_enabled,
        archive_signing_key_env=_req_str(sec, "archive_signing_key_env", "secrets", "ARCHIVE_SIGNING_KEY"),
    )


def read_config_text(path: str | Path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError(f"無法讀取設定檔：{type(e).__name__}") from None


def load_config(path: str | Path, *, pepper: str | None = None, env: Mapping[str, str] | None = None) -> Config:
    return parse_config(read_config_text(path), pepper=pepper, env=env)


def default_config(*, pepper: str | None = None, env: Mapping[str, str] | None = None) -> Config:
    return replace(parse_config("", pepper=pepper, env=env), version="default")
