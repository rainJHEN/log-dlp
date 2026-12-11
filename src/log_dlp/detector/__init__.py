from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING

from log_dlp.detector.builtin import CARD_RUN, PATTERNS, keyword_type
from log_dlp.detector.checksum import card_spans, valid_old_arc, valid_tw_id, valid_ubn
from log_dlp.detector.context import CONTEXT_TYPES, Hint, combine, field_hint, key_hint, text_hint
from log_dlp.detector.fields import escape_view, find_values, newline_cuts
from log_dlp.detector.fullwidth import fold_fullwidth
from log_dlp.detector.urlenc import encoded_segments

if TYPE_CHECKING:  # config 會 import detector.context，執行期不可反向 import 以免循環
    from log_dlp.config import Config


# 祕密類型：不能假名化（相同的密碼會換成相同的代號，看得出哪些帳號共用密碼），
# 封存時不管設定成什麼遮法一律丟棄成 [REDACTED]
SECRET_TYPES = frozenset({"password", "cvv", "api_key", "jwt"})


@dataclass(frozen=True)
class Finding:
    type: str
    detector: str  # regex | checksum | keyword | field_hint | custom | context
    start: int
    end: int
    action: str
    container: bool = False  # 值原本是清單／物件（記錄的 list、dict，或 log 文字裡沒加引號的括號值）


def _allowed(text: str, start: int, end: int, config: Config, raw: str | None = None) -> bool:
    """text 為比對用（全形已折成半形）的文字，raw 為與它等長的原文（沒有時為 None）：
    text[start:end] 或 raw[start:end] 任一個整段符合白名單就放行。"""
    values = [text[start:end]] if raw is None else [text[start:end], raw[start:end]]
    return any(p.fullmatch(v) for p in config.allow_patterns for v in values)


def _card_run_end(text: str, start: int, end: int) -> int:
    """無引號值在空白處結束（card_no=4111 1111 1111 1111 只到 4111）；
    值若是一串數字群組的開頭，延伸到整串（與 checksum finding 合併後的範圍相同）。"""
    m = CARD_RUN.match(text, start)
    return m.end() if m is not None and m.end() > end else end


def _one_card(text: str, start: int, end: int) -> bool:
    """整值（start..end，已延伸到整串數字群組）恰為一張合格卡號。"""
    return card_spans(text, start, end) == [(start, end)]


_FORMAT_ACTIONS = frozenset({"keep_last4", "mask_phone", "mask_email", "keep_ends"})


def _not_one_card(action: str) -> str:
    """值不是一張合格卡號（如卡號接 CVV）：保留格式會露出非卡號的數字，改為 mask；更嚴格的動作照用。"""
    return "mask" if action in _FORMAT_ACTIONS else action


# Authorization 值為「已知 scheme 憑證」時只遮憑證（Bearer／Basic 等 scheme 本身不敏感）；
# 無引號的值在第一個空白就結束，所以範圍延伸到憑證結尾。
# 只認得已知 scheme：沒有 scheme 的憑證後面接其他文字（Authorization: <token> from ...）不可被當成 scheme 放行
_AUTH_KEYS = frozenset({"authorization", "proxy-authorization"})
_SCHEMES = r"(?:Bearer|Basic|Token|Digest|Negotiate|NTLM|ApiKey|AWS4-HMAC-SHA256|Hawk|OAuth|DPoP)"
_CRED = r"[^\s,;\"'}\]]+"
_PARAM = r"[\w-]+=(?:\"[^\"]*\"|[^\s,]+)"
# 憑證自己加了引號（Bearer "tok…"、Basic 'tok…'）：連引號整段遮；引號沒結尾時遮到空白為止
# 空引號後緊接文字（Bearer ""tok…）：與空引號值後接文字同樣處理，連那段文字遮到無引號值的終點
_QUOTED_CRED = r"(?:\"\"|'')[^\s,;&})]*|\"[^\"\n]+\"|'[^'\n]+'|[\"'][^\s\"']*"
_AUTH_SCHEME = re.compile(_SCHEMES + r"[ \t]+(?P<cred>" + _CRED + ")", re.IGNORECASE)
# 無引號值：憑證可以是參數清單（AWS4 的 Credential=…, SignedHeaders=…, Signature=…、Digest 的 username="u", …），整串遮
_AUTH_SCHEME_BARE = re.compile(
    _SCHEMES + r"[ \t]+(?P<cred>" + _QUOTED_CRED
    + r"|(?:" + _PARAM + "|" + _CRED + r")(?:,\s*" + _PARAM + ")*)", re.IGNORECASE
)
# 無引號值的第一個字不是已知 scheme，但後面隔一個空白接著像憑證的字（token68）：兩個字都遮
_AUTH_UNKNOWN_BARE = re.compile(_CRED + r"[ \t](?P<cred>[A-Za-z0-9._~+/-]{8,}=*)(?=[\s,;\"'}\]]|$)")
# 第一個字長得像 scheme 名稱（英文字母、-、_，結尾可帶幾位數字，如 Custom、MyScheme-V2）而不是已知 scheme：
# 後面隔空白的下一個字（到空白或 , ; & 為止）當成憑證一起遮。
# 第一個字本身像憑證（d9Fq2…、abc123secret）時不延伸，後面的 from 10.0.0.1、next 照舊保留
# 下一個字加了引號（Custom "tok en"、Custom ""tok）時連引號整段遮
_AUTH_SCHEME_LIKE = re.compile(r"[A-Za-z][A-Za-z_-]{0,31}\d{0,4}[ \t]+(?P<cred>"
                               + _QUOTED_CRED + r"|[^\s,;&\"'}\]]+)")
# 下一個字像新欄位（user=bob、user: bob）時不遮；ab:cd 這種冒號後直接接字的仍當成憑證
_NEXT_FIELD = re.compile(r"[A-Za-z_][\w.-]*(?:=|:(?:\s|$))")


# 同一行可能有很多 Authorization 欄位：同一段文字只折一次（str 的 hash 會快取，查表為常數時間）
_folded = lru_cache(maxsize=8)(fold_fullwidth)


def _auth_span(text: str, start: int, end: int, bare: bool = True) -> tuple[int, int]:
    """Authorization 值的遮罩範圍：已知 scheme 只遮後面的憑證，其餘遮整個值（無引號值見上方的延伸）。

    scheme 與後面的空白在全形折疊後的文字上判斷（ＢＥＡＲＥＲ、全形空白），範圍等長、對應原文。
    bare：值是無引號值（由 find_values 傳出；記錄鍵的整個值也算），引號值只遮到值的結尾。
    回傳的範圍一定 start <= end；萬一不成立就退回遮整個值。
    """
    s, e = _auth_cred(_folded(text), start, end, bare)
    if e > end:  # 憑證往值的終點之後延伸時，不越過「字面 \r\n 緊接下一個欄位名稱」處（9-14）
        cut = newline_cuts(text, end, e)
        e = cut[0] if cut else e
    return (s, e) if start <= s <= e else (start, end)


def _auth_cred(text: str, start: int, end: int, bare: bool) -> tuple[int, int]:
    m = (_AUTH_SCHEME_BARE if bare else _AUTH_SCHEME).match(text, start)
    if m is not None:
        # 引號值遮到值的結尾為止：不超過（跳脫 JSON 的 \" 前的反斜線不可被吃掉），也不提早停（憑證後的字照遮）
        return m.start("cred"), max(end, m.end("cred")) if bare else end
    if bare:
        m = _AUTH_UNKNOWN_BARE.match(text, start)
        if m is not None:
            return start, max(end, m.end("cred"))
        m = _AUTH_SCHEME_LIKE.match(text, start)
        if m is not None and m.start("cred") >= end and not _NEXT_FIELD.match(text, m.start("cred")):
            return start, max(end, m.end("cred"))
    return start, end


def type_action(type_: str, config: Config) -> str | None:
    """類型目前的遮法：內建類型看 config.builtin（關閉或暫停回 None）；自訂類型用第一條同名規則的 action。"""
    if type_ in config.builtin:
        action = config.builtin[type_]
        return None if action is None or action == "off" else action
    rule = next((r for r in config.custom if r.name == type_), None)
    return None if rule is None else rule.action


def _by_key(text: str, key: str, start: int, end: int, config: Config, hint: Hint | None,
            container: bool = False, bare: bool = True) -> list[Finding]:
    """鍵名本身判定該值敏感：內建關鍵字、「是個資」欄位名稱（hint）、
    使用者加的四類以外提示詞（field_hint，只認整個名稱）與自訂 field 規則。

    container：值原本是清單／物件，假名化時不把整個值當成一個號碼。
    bare：值是無引號值（見 find_values）；記錄鍵的整個值也當成無引號值。
    """
    found = []
    if hint is not None and hint[0] == "sensitive":
        action = config.builtin.get(hint[1])
        if action is not None and action != "off":
            value_end = end
            if hint[1] == "card_number":
                value_end = _card_run_end(text, start, end)  # 遮整串，避免後面幾組數字外洩
                if not _one_card(text, start, value_end):
                    action = _not_one_card(action)
            found.append(Finding(hint[1], "context", start, value_end, action, container))
    type_ = keyword_type(key, config.context.keyword_off)
    if type_ is not None:
        action = config.builtin.get(type_)
        if action is not None and action != "off":
            key_start, key_end = _auth_span(text, start, end, bare) if key in _AUTH_KEYS else (start, end)
            found.append(Finding(type_, "keyword", key_start, key_end, action, container))
    type_ = field_hint(key, config.context)
    if type_ is not None:
        # 整個值照該類型的遮法；值長得不像該類型時，redact 的 _format_safe 會退回 mask
        action = type_action(type_, config)
        if action is not None:
            found.append(Finding(type_, "field_hint", start, end, action, container))
    for rule in config.custom:
        if rule.field == key:
            found.append(Finding(rule.name, "custom", start, end, rule.action, container))
    return found


_WORD = re.compile(r"\w+")
_STRICT_BARE = re.compile(r"[A-Za-z0-9_.\-]*")
_CHECKSUM_TYPES = frozenset({"tw_id", "arc_id", "card_number", "ubn"})


def _checked_spans(type_: str, text: str, start: int, end: int) -> list[tuple[int, int]]:
    """依檢查碼決定命中範圍；沒通過回空清單（不產生 finding）。"""
    if type_ == "card_number":
        return card_spans(text, start, end)
    value = text[start:end]
    if type_ == "tw_id":
        ok = valid_tw_id(value)
    elif type_ == "arc_id":
        ok = valid_tw_id(value) if value[1].isdigit() else valid_old_arc(value)
    else:
        ok = valid_ubn(value)
    return [(start, end)] if ok else []


def _sensitive(hint: Hint | None) -> bool:
    return hint is not None and hint[0] == "sensitive"


def _card_hits(text: str, config: Config, action: str, hint_at,
               raw: str | None = None) -> list[tuple[Finding, Hint | None]]:
    """開啟檢查碼時的卡號：CARD_RUN 整串數字為候選，由 card_spans 找出卡號。

    句子提示為「是個資」時，13–19 位而檢查碼不過的整串、或超過 19 位的整串（卡號直接接 CVV 等），
    以 context finding 遮整串（規格第 5 節，偏向多遮）；這類整串不是一張卡號，不保留後四碼。
    raw 為全形折疊前的原文（等長），白名單也比對原文。
    """
    rules = config.context
    found = []
    for m in CARD_RUN.finditer(text):
        spans = card_spans(text, m.start(), m.end())
        for s, e in spans:
            if not _allowed(text, s, e, config, raw):
                found.append((Finding("card_number", "checksum", s, e, action), hint_at(s)))
        if not rules.enabled:
            continue
        run = m.group()
        n = len(run) - run.count(" ") - run.count("-")
        if n < 13 or (n <= 19 and spans):
            continue  # 長相不符（卡號末四碼 1234 這類）或第二輪已有命中
        hint = hint_at(m.start())
        if _sensitive(hint) and not _allowed(text, m.start(), m.end(), config, raw):
            found.append((Finding("card_number", "context", m.start(), m.end(), _not_one_card(action)), hint))
    return found


def _sensitive_key_skips(text: str, rules, fields: list[tuple[int, int, int, int]]):
    """回傳 hint_at(start)：號碼前面的句子提示。

    fields 為「是個資」欄位 (值起點, 值終點, 鍵起點, 鍵終點)：號碼落在其值內時，該鍵本身的文字不再當成句子提示
    （否則 phone=A123456788 會因鍵 phone 被當句子提示而多出 tw_id，蓋過規格 4.1 的鍵名類型）。
    find_values 的範圍彼此不是巢狀就是不相交，以 parent 指標找出包住號碼的各層欄位。
    """
    if not fields:
        return lambda start: text_hint(text, start, rules)
    fields = sorted(fields, key=lambda f: (f[0], -f[1]))
    starts = [f[0] for f in fields]
    parent: list[int] = []
    stack: list[int] = []
    for i, (s, e, _, _) in enumerate(fields):
        while stack and fields[stack[-1]][1] <= s:
            stack.pop()
        parent.append(stack[-1] if stack else -1)
        stack.append(i)

    def hint_at(start: int) -> Hint | None:
        skip = []
        j = bisect_right(starts, start) - 1
        while j >= 0:
            s, e, ks, ke = fields[j]
            if start < e:
                skip.append((ks, ke))
            j = parent[j]
        return text_hint(text, start, rules, tuple(skip))

    return hint_at


def _by_pattern(text: str, config: Config, hint_at=None,
                raw: str | None = None) -> list[tuple[Finding, Hint | None]]:
    """內建正規表示式與自訂 pattern 規則；四種類型的命中附上號碼前面的句子提示。

    句子提示為「是個資」而檢查碼不過的長相命中，改以 context finding 補上。
    raw 為全形折疊前的原文（與 text 等長）：白名單比對 text 或 raw 任一段；
    自訂 pattern 在 text 與 raw 上各跑一次（寫給全形字的舊規則照樣有效），相同的 finding 只留一筆。
    """
    rules = config.context
    if hint_at is None:
        hint_at = lambda start: text_hint(text, start, rules)  # noqa: E731
    found: list[tuple[Finding, Hint | None]] = []
    for type_, pattern in PATTERNS.items():
        action = config.builtin.get(type_)
        if action is None or action == "off":
            continue
        if type_ == "ubn" and not config.checksum:
            continue  # 關閉檢查碼時重現 v0.1.0：沒有統編類型
        checked = config.checksum and type_ in _CHECKSUM_TYPES
        if checked and type_ == "card_number":
            # 卡號前後可能黏著其他數字群組，候選取整串
            found.extend(_card_hits(text, config, action, hint_at, raw))
            continue
        hinted = type_ in CONTEXT_TYPES
        for m in pattern.finditer(text):
            spans = _checked_spans(type_, text, m.start(), m.end()) if checked else [m.span()]
            hint = hint_at(m.start()) if hinted else None
            if not spans and _sensitive(hint) and not _allowed(text, m.start(), m.end(), config, raw):
                found.append((Finding(type_, "context", m.start(), m.end(), action), hint))
            for s, e in spans:
                if not _allowed(text, s, e, config, raw):
                    found.append((Finding(type_, "checksum" if checked else "regex", s, e, action), hint))
    views = (text,) if raw is None or raw == text else (text, raw)
    custom: dict[Finding, None] = {}
    for rule in config.custom:
        if rule.pattern is None:
            continue
        for view in views:
            for m in rule.pattern.finditer(view):
                s, e = m.span()
                if e > s and not _allowed(text, s, e, config, raw):
                    custom[Finding(rule.name, "custom", s, e, rule.action)] = None
    found.extend((f, None) for f in custom)
    return found


def _release(found: list[tuple[Finding, Hint | None]], hinted: list[tuple[int, int, Hint, int]],
             keyed: list[tuple[int, int]]) -> list[Finding]:
    """四種類型的 regex／checksum 命中：combine(最內層提示欄位, 句子提示) 為「不是個資」時移除。

    hinted 為命中提示詞的欄位 (值起點, 值終點, 提示, 放行終點)；最內層依值終點決定，
    欄位的「不是個資」只到保守的放行終點（同白名單），避免沒結尾的引號／括號把整行放行。
    find_values 的範圍彼此不是巢狀就是不相交，依起點掃描時，包住目前起點的範圍形成一條由外而內的堆疊。
    keyed 為所有命中提示詞的欄位值範圍（含因 K 而不採用者）：號碼起點落在其中時由欄位名稱判斷，
    句子的「不是個資」不採用（句子提示詞往往就是該欄位的鍵，例如 order_id=4111 1111 1111 1111）。
    """
    if not any(h[2][0] == "not_sensitive" for h in hinted) and not any(
        h is not None and h[0] == "not_sensitive" for _, h in found
    ):
        return [f for f, _ in found]
    spans = sorted(hinted, key=lambda h: (h[0], -h[1]))
    tops: list[tuple[int, int]] = []  # 巢狀或不相交 → 最外層範圍即聯集
    for s, e in sorted(keyed, key=lambda r: (r[0], -r[1])):
        if not tops or s >= tops[-1][1]:
            tops.append((s, e))
    top_starts = [s for s, _ in tops]
    out, stack, i = [], [], 0
    for f, sentence in sorted(found, key=lambda p: p[0].start):
        if f.type not in CONTEXT_TYPES or f.detector not in ("regex", "checksum"):
            out.append(f)
            continue
        while i < len(spans) and spans[i][0] <= f.start:
            while stack and stack[-1][1] <= spans[i][0]:
                stack.pop()
            stack.append(spans[i])
            i += 1
        while stack and stack[-1][1] <= f.start:
            stack.pop()
        inner = next((h for h in reversed(stack) if f.end <= h[1]), None)
        field = None
        if inner is not None and (inner[2][0] == "sensitive" or f.end <= inner[3]):
            field = inner[2]
        if sentence is not None and sentence[0] == "not_sensitive":
            j = bisect_right(top_starts, f.start) - 1
            if j >= 0 and f.start < tops[j][1]:
                sentence = None
        hint = combine(field, sentence)
        if hint is None or hint[0] != "not_sensitive":
            out.append(f)
    return out


def _bracket_value(text: str, start: int) -> bool:
    """log 文字裡的值本身是括號（清單／物件），不是引號裡長得像括號的字串。"""
    return text[start] in "[{" and (start == 0 or text[start - 1] not in "\"'")


# 只有 + 的片段裡，夾在兩個數字之間的 +（一個或連續多個）當成拿掉再比對：A12345+6789、+886+912+345+678
_PLUS_JOIN = re.compile(r"(?<=[0-9])\++(?=[0-9])")
_JOIN_TYPES = ("tw_id", "arc_id", "phone", "card_number")
# 卡號、手機只在 + 切開的分組長得像真實號碼的寫法時才接起來（一般用 + 串起來的數字清單，
# 接起來剛好 13–19 位又過 Luhn 的約有一成）；身分證／居留證怎麼拆都可以（檢查碼與開頭字母把關）
_PLUS_SPLIT = re.compile(r"\++")
_JOIN_LAYOUTS = {
    "card_number": {(4, 4, 4, 4), (4, 6, 5), (4, 6, 4), (4, 4, 4, 4, 3)},
    "phone": {(4, 3, 3), (4, 6), (3, 3, 3, 3), (3, 9), (3, 3, 6)},  # 09xx+xxx+xxx、+886+9xx+xxx+xxx
}


def _join_layout_ok(type_: str, span: str) -> bool:
    layouts = _JOIN_LAYOUTS.get(type_)
    if layouts is None:
        return True
    return tuple(len(g) for g in _PLUS_SPLIT.split(span.lstrip("+"))) in layouts


def _fold_keep_plus(seg: str) -> str:
    """折半形，但全形 ＋ 不折：它不是 URL 編碼，不當成可拿掉的 +。"""
    return "".join(r if r == "＋" else c for r, c in zip(seg, fold_fullwidth(seg)))


def _plus_joined(seg: str, config: Config) -> list[tuple[Finding, Hint | None]]:
    """seg 為只有 + 的片段（已折半形，與原文等長）。回傳相對片段起點的命中，只留跨過被拿掉的 + 的範圍
    （沒跨過的與解碼後的比對重複，且不可蓋過它的句子提示）。檢查碼照常；句子提示在解碼後的片段上算。"""
    drop = {i for m in _PLUS_JOIN.finditer(seg) for i in range(m.start(), m.end())}
    if not drop:
        return []
    idx = [i for i in range(len(seg)) if i not in drop]
    joined = "".join(seg[i] for i in idx)
    decoded = seg.replace("+", " ")
    found: list[tuple[Finding, Hint | None]] = []
    for type_ in _JOIN_TYPES:
        action = config.builtin.get(type_)
        if action is None or action == "off":
            continue
        checked = config.checksum and type_ in _CHECKSUM_TYPES
        if checked and type_ == "card_number":
            spans = [sp for m in CARD_RUN.finditer(joined) for sp in card_spans(joined, m.start(), m.end())]
        else:
            spans = [sp for m in PATTERNS[type_].finditer(joined)
                     for sp in (_checked_spans(type_, joined, m.start(), m.end()) if checked else [m.span()])]
        for s, e in spans:
            os_, oe = idx[s], idx[e - 1] + 1
            if oe - os_ == e - s:
                continue  # 沒跨過被拿掉的 +
            if not _join_layout_ok(type_, seg[os_:oe]):
                continue
            if any(p.fullmatch(v) for p in config.allow_patterns for v in (joined[s:e], seg[os_:oe])):
                continue
            found.append((Finding(type_, "checksum" if checked else "regex", os_, oe, action),
                          text_hint(decoded, os_, config.context)))
    return found


def _decoded_keys(decoded: str, config: Config) -> list[Finding]:
    """URL 編碼片段解碼後的「鍵=值」（q=password%3Dhunter2）：以欄位名稱判斷，只用來加遮。

    內建敏感字眼、「是個資」欄位名稱與自訂 field 規則照常套用；片段裡的白名單欄位、
    「不是個資」欄位名稱都不放行（解碼後的文字是外部輸入，不該借它放行其他命中）。
    """
    found = []
    for k, s, e, _, _, _, _, bare in find_values(decoded):
        hint = key_hint(k, config.context)
        found.extend(_by_key(decoded, k, s, e, config, hint if _sensitive(hint) else None,
                             _bracket_value(decoded, s), bare))
    return found


def detect(text: str, config: Config, key: str | None = None, container: bool = False) -> list[Finding]:
    """container=True：text 是記錄裡清單／物件轉成的文字，整段（key 的值）的 finding 帶 container。"""
    # 記錄鍵用原始字串比對提示詞：str.lower 會把 K（U+212A）轉成 k，可能誤中「不是個資」的 sku
    key_ctx = key_hint(key, config.context)
    if key is not None:
        key = key.lower()
        if key in config.allow_fields:
            return []
    findings: list[Finding] = (
        _by_key(text, key, 0, len(text), config, key_ctx, container) if key is not None and text else []
    )
    allowed_spans: list[tuple[int, int]] = []
    hinted: list[tuple[int, int, Hint, int]] = []  # 命中提示詞的欄位，見 _release
    keyed: list[tuple[int, int]] = []
    if key_ctx is not None and text:
        hinted.append((0, len(text), key_ctx, len(text)))
        keyed.append((0, len(text)))
    # find_values 的鍵已經 str.lower：文字含 K（U+212A）時無法確認原始鍵，不採用其「不是個資」提示
    kelvin = "\u212a" in text
    sens_fields: list[tuple[int, int, int, int]] = []
    view = escape_view(text)  # 號碼比對與句子提示把跳脫換行當成換行（等長，範圍與原文相同）
    for k, s, e, allow_end, ks, closed, certain, bare in find_values(text, view):
        # 鍵名不確定的欄位只用來加遮：不進白名單，也不採用「不是個資」提示（仍擋住句子的「不是個資」）
        if certain and k in config.allow_fields:
            allowed_spans.append((s, allow_end))
        else:
            hint = key_hint(k, config.context)
            findings.extend(_by_key(text, k, s, e, config, hint, _bracket_value(text, s), bare))
            if _sensitive(hint):
                sens_fields.append((s, e, ks, _WORD.match(text, ks).end()))  # 原文的鍵長度（lower 可能改變長度）
            if hint is not None:
                keyed.append((s, e))
                if not (kelvin and hint[0] == "not_sensitive"):
                    if hint[0] == "not_sensitive" and not certain:
                        allow_end = s  # 仍是最內層欄位（外層的「不是個資」不越過它），但什麼都不放行
                    elif hint[0] == "not_sensitive" and not closed:
                        # 無引號或沒有結尾的值：放行只到第一個非 [A-Za-z0-9_.-] 字元（| : / ] > 與全形標點都會停）
                        allow_end = min(allow_end, _STRICT_BARE.match(text, s).end())
                    hinted.append((s, e, hint, allow_end))

    found: list[tuple[Finding, Hint | None]] = [(f, None) for f in findings]
    folded = fold_fullwidth(view)  # 一般句子裡的全形號碼（Ａ１２３…）也比得到；等長，範圍仍對應原文
    hint_at = _sensitive_key_skips(folded, config.context, sens_fields)
    found.extend(_by_pattern(folded, config, hint_at, view))
    # 編碼片段在未折疊的文字上找：全形 ＋、％ 不是 URL 編碼，不可讓整句中文變成一個片段
    for start, end, decoded in encoded_segments(view):
        # 解碼後再折半形（瀏覽器把全形號碼送成 %EF%BC%A1…）；句子提示在解碼後的文字中計算。
        # 含 %XX：解碼會改變長度，finding 範圍為整個編碼片段；
        # 只有 +（解碼等長）：範圍對回原位置，不把同片段裡的其他字（如 email 後的冒號、整句中文）一起遮掉
        exact = len(decoded) == end - start
        # 片段外、號碼前面寫了「是個資」的詞（卡號 1111+2222…）：解碼後的文字看不到它，照樣採用；
        # 片段外的「不是個資」不採用（不借外面的詞放行解碼後的命中）
        outer = hint_at(start)
        dec = fold_fullwidth(decoded)
        seg_hint = None
        if _sensitive(outer):
            seg_hint = lambda s, d=dec, o=outer: text_hint(d, s, config.context) or o  # noqa: E731
        found.extend(
            (Finding(f.type, f.detector, start + f.start, start + f.end, f.action) if exact
             else Finding(f.type, f.detector, start, end, f.action), h)
            for f, h in _by_pattern(dec, config, seg_hint, raw=decoded)
        )
        found.extend(
            (Finding(f.type, f.detector, start + f.start, start + f.end, f.action, f.container) if exact
             else Finding(f.type, f.detector, start, end, f.action, f.container), None)
            for f in _decoded_keys(decoded, config)
        )
        if exact:
            found.extend(
                (Finding(f.type, f.detector, start + f.start, start + f.end, f.action), h)
                for f, h in _plus_joined(_fold_keep_plus(view[start:end]), config)
            )

    findings = _release(found, hinted, keyed)
    findings = [f for f in findings if not any(s <= f.start and f.end <= e for s, e in allowed_spans)]
    # 連字號鍵名與其最後一段（user-password／password）可能對同一個值各判一次：完全相同的只留一筆
    findings = list(dict.fromkeys(findings))
    findings.sort(key=lambda f: (f.start, f.end))
    return findings
