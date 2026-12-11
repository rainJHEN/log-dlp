from __future__ import annotations

import re
import unicodedata
from dataclasses import replace
from typing import TYPE_CHECKING
from urllib.parse import unquote_plus

from log_dlp.detector import Finding
from log_dlp.detector.builtin import CARD_RUN, PATTERNS
from log_dlp.detector.checksum import card_spans
from log_dlp.pseudonym import CODE_LEN, pseudonym

if TYPE_CHECKING:
    from log_dlp.config import Config, KeepEnds

SEVERITY = {"drop": 5, "mask": 4, "hmac": 3, "keep_last4": 2, "mask_phone": 2, "mask_email": 2, "keep_ends": 2,
            "report": 1}

_PCT = re.compile(r"%[0-9A-Fa-f]{2}")
_FORMAT = frozenset({"keep_last4", "mask_phone", "mask_email", "keep_ends"})
_CUSTOM_FORMAT = frozenset({"keep_last4", "keep_ends"})  # 自訂類型可用的格式保留遮法
_SINGLE_TYPE = _FORMAT | {"hmac"}  # 只適用於單一類型的值；聯集內有多種類型時改為 mask


def _keep_last4(value: str) -> str:
    total = sum(c.isdigit() for c in value)
    if total < 5:
        return "[REDACTED]"
    seen = 0
    out = []
    for c in value:
        if c.isdigit():
            seen += 1
            out.append(c if seen > total - 4 else "*")
        else:
            out.append(c)
    return "".join(out)


def _keep_ends(value: str, k: KeepEnds) -> str:
    """保留前 front、後 back 個字母或數字（任何文字，含全形與中文），其餘換成 k.char；分隔符號等原樣。"""
    total = sum(c.isalnum() for c in value)
    seen = 0
    out = []
    for c in value:
        if c.isalnum():
            seen += 1
            out.append(c if seen <= k.front or seen > total - k.back else k.char)
        else:
            out.append(c)
    return "".join(out)


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    return f"{local[:1]}***@{domain}"


def _mask_phone(value: str) -> str:
    digits = [c for c in value if c.isdigit()]
    return "09**-***-" + "".join(digits[-3:])


def _decode(span: str) -> str:
    return unquote_plus(span) if _PCT.search(span) else span


def _patterns(type_: str, config: Config | None) -> list[re.Pattern]:
    """該類型的格式比對：內建類型用內建 pattern；自訂類型用 config.custom 中同名規則的 pattern。"""
    pattern = PATTERNS.get(type_)
    if pattern is not None:
        return [pattern]
    if config is None:
        return []
    return [r.pattern for r in config.custom if r.name == type_ and r.pattern is not None]


def _keep_ends_params(finding: Finding, config: Config | None) -> KeepEnds | None:
    return config.keep_ends.get(finding.type) if config is not None else None


def _format_safe(finding: Finding, span: str, config: Config | None) -> Finding:
    """格式保留只用於整段剛好是一個該類型的值；範圍較寬（例如解碼片段）時改為 mask。

    自訂類型只可用 keep_last4、keep_ends；mask_phone、mask_email 會捏造手機／Email 格式，一律改為 mask。
    keep_ends 另需設定中的參數，且字母數字多於 front＋back（否則會整段露出）；不符時改為 mask。
    """
    if finding.action not in _FORMAT:
        return finding
    if finding.type not in PATTERNS and finding.action not in _CUSTOM_FORMAT:
        return replace(finding, action="mask")
    value = _decode(span)
    if any(p.fullmatch(value) for p in _patterns(finding.type, config)):
        if finding.action != "keep_ends":
            return finding
        k = _keep_ends_params(finding, config)
        if k is not None and sum(c.isalnum() for c in value) > k.front + k.back:
            return finding
    return replace(finding, action="mask")


def _number(finding: Finding, value: str, config: Config) -> str | None:
    """段內唯一完整命中該類型的號碼；找不到或不只一個時回 None（改為整段遮）。

    代號要跟「查代號」換出來的一樣，所以只能用號碼本身算，不能用合併或解碼後較寬的整段：
    內建類型用該類型的 pattern（開啟檢查碼時卡號用 card_spans）；自訂 pattern 規則用自己的 pattern；
    自訂欄位規則用整個值，但值原本是清單／物件（finding.container）時不算（裡面可能有好幾個號碼）；
    原本就是字串的 "[1]" 照樣是一個號碼。
    先轉成半形（NFKC）再找，全形號碼才找得到；pseudonym() 會再轉一次，半形號碼的代號不變。
    """
    type_ = finding.type
    value = unicodedata.normalize("NFKC", value)
    if type_ == "card_number" and config.checksum:
        hits = [value[s:e] for m in CARD_RUN.finditer(value) for s, e in card_spans(value, m.start(), m.end())]
    elif type_ in PATTERNS:
        hits = [m.group() for m in PATTERNS[type_].finditer(value)]
    else:
        rule = next((r for r in config.custom if r.name == type_ and r.prefix is not None), None)
        if rule is None:
            return None
        if rule.pattern is not None:
            hits = [m.group() for m in rule.pattern.finditer(value) if m.end() > m.start()]
        else:
            hits = [] if finding.container else [value]
    return hits[0] if len(hits) == 1 else None


def _code(finding: Finding, span: str, config: Config | None, preview: bool,
          codes: list[str] | None = None) -> tuple[str, str]:
    """假名化：有金鑰且該類型有前綴時，以段內唯一的號碼算代號；否則同 mask（v0.4.0 的行為）。

    回傳 (替換文字, 實際用的 action)：退回整段遮時 action 為 mask，紀錄才不會寫成沒做到的 hmac。

    preview（試跑、設定畫面、/scan）只顯示「前綴 + 12 個 *」的樣子，不算真代號：
    真代號只能從有次數上限與紀錄的「查代號」或真正處理的 log 取得。
    """
    prefix = config.hmac_prefix.get(finding.type) if config is not None else None
    if config is None or config.pepper is None or prefix is None:
        return f"[{finding.type}]", "mask"
    number = _number(finding, span, config)
    if number is None:
        return f"[{finding.type}]", "mask"
    if preview:
        return prefix + "*" * CODE_LEN, "hmac"
    code = pseudonym(config.pepper, finding.type, number, prefix)
    if codes is not None:
        codes.append(code)  # 只收實際算出來的真代號（給封存索引用）
    return code, "hmac"


def _replacement(finding: Finding, span: str, config: Config | None) -> str:
    """hmac 以外的遮法（hmac 由 redact 呼叫 _code，連同實際用的 action 一起決定）。"""
    if finding.action == "report":
        return span
    span = _decode(span)
    match finding.action:
        case "mask":
            return f"[{finding.type}]"
        case "mask_phone":
            return _mask_phone(span)
        case "mask_email":
            return _mask_email(span)
        case "keep_last4":
            return _keep_last4(span)
        case "keep_ends" if (k := _keep_ends_params(finding, config)) is not None:
            return _keep_ends(span, k)
        case _:  # drop 與未知 action 一律 fail-closed
            return "[REDACTED]"


def _checksum_report(f: Finding) -> bool:
    # 檢查碼通過的 report（統編）不改變輸出，不計入「多種類型」；其餘 report（如 ip）維持 v0.1.0 行為
    return f.action == "report" and f.detector == "checksum"


def _merge(findings: list[Finding]) -> list[Finding]:
    """有交集（半開區間至少共用一字元）者合併成聯集，取最嚴格者。"""
    merged: list[Finding] = []
    group: list[Finding] = []
    group_end = 0

    def flush():
        best = max(group, key=lambda f: (SEVERITY.get(f.action, SEVERITY["drop"]), f.end - f.start))
        action = best.action
        if action not in SEVERITY:
            action = "drop"
        elif action in _SINGLE_TYPE and len({f.type for f in group if not _checksum_report(f)}) > 1:
            action = "mask"  # 格式型遮罩會保留部分字元、代號只代表一種類型，聯集內另一類型的值會外洩或被誤認
        merged.append(replace(best, start=min(f.start for f in group), end=group_end, action=action))

    for f in sorted(findings, key=lambda f: (f.start, f.end)):
        if group and f.start < group_end:
            group.append(f)
            group_end = max(group_end, f.end)
        else:
            if group:
                flush()
            group, group_end = [f], f.end
    if group:
        flush()
    return merged


def redact(text: str, findings: list[Finding], config: Config | None = None, *,
           preview: bool = False, codes: list[str] | None = None) -> tuple[str, list[Finding]]:
    """codes：有給清單時，把這次實際產生的真代號依出現順序加進去（preview 不算真代號，不會加）。

    config 用於 keep_ends 的參數、自訂類型的格式比對與假名化（金鑰、前綴）；為 None 時行為同 v0.3.1。

    preview=True 給試跑、設定畫面與 /scan 用：假名化只顯示「前綴 + 12 個 *」，不算真代號。
    """
    out: list[str] = []
    result: list[Finding] = []
    pos = 0
    length = 0
    for f in _merge(findings):
        f = _format_safe(f, text[f.start:f.end], config)
        out.append(text[pos:f.start])
        length += f.start - pos
        if f.action == "hmac":
            rep, action = _code(f, _decode(text[f.start:f.end]), config, preview, codes)
            f = replace(f, action=action)
        else:
            rep = _replacement(f, text[f.start:f.end], config)
        out.append(rep)
        result.append(replace(f, start=length, end=length + len(rep)))
        length += len(rep)
        pos = f.end
    out.append(text[pos:])
    return "".join(out), result
