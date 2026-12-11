import copy
import json
import re
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Callable

from log_dlp.config import Config
from log_dlp.detector import SECRET_TYPES, Finding, detect, type_action
from log_dlp.detector.builtin import keyword_type
from log_dlp.detector.checksum import luhn_valid
from log_dlp.detector.context import field_hint, key_hint
from log_dlp.redact import SEVERITY, redact

_META_KEYS = ("date", "container_name", "container_id")
_META_MAX_LEN = 256
# 整數只看真實卡別的開頭（IIN 範圍）與長度：(開頭下限, 開頭上限, 允許的位數)
_LONG = frozenset(range(16, 20))
_CARD_BRANDS = (
    (4, 4, frozenset({13, 16, 19})),                                  # Visa
    (51, 55, frozenset({16})), (2221, 2720, frozenset({16})),         # Mastercard
    (34, 34, frozenset({15})), (37, 37, frozenset({15})),             # Amex
    (6011, 6011, _LONG), (644, 649, _LONG), (65, 65, _LONG),          # Discover
    (3528, 3589, _LONG),                                              # JCB
    (62, 62, _LONG),                                                  # UnionPay
    (300, 305, frozenset({14})), (36, 36, frozenset({14})), (38, 38, frozenset({14})),  # Diners
)
# Fluent Bit 加上的容器中繼資料：格式完全符合 Docker 產生的樣子才不掃描（64 位十六進位 ID 中間的數字會被當成卡號）；
# 長得不一樣就照一般內容掃描（fail-closed）
_TRUSTED_META = {
    "container_id": re.compile(r"[0-9a-f]{64}"),
    "container_name": re.compile(r"/[A-Za-z0-9][A-Za-z0-9_.-]*"),
}


@dataclass
class Result:
    redacted_record: dict
    archive_record: dict | None
    findings: list[dict]

    @property
    def record(self) -> dict:
        """相容別名，等同 redacted_record。"""
        return self.redacted_record


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _sensitive(key: str, config: Config) -> bool:
    k = key.lower()
    type_ = keyword_type(k, config.context.keyword_off)
    if type_ is not None and config.builtin.get(type_, "off") != "off":
        return True
    hint = key_hint(key, config.context)
    if hint is not None and hint[0] == "sensitive" and config.builtin.get(hint[1], "off") != "off":
        return True
    # 使用者加的四類以外提示詞：與 detect 的 _by_key 一致，該類型有遮法時整個值當成敏感
    type_ = field_hint(key, config.context)
    if type_ is not None and type_action(type_, config) is not None:
        return True
    return any(rule.field == k for rule in config.custom)


def _archived(text: str, found: list[Finding]) -> str:
    """封存用：只把 drop（含未知 action，fail-closed）與祕密類型的命中換成 [REDACTED]，其餘一字不改。
    found 是 detect 的結果，位置對應原文。"""
    spans = sorted((f.start, f.end) for f in found
                   if f.type in SECRET_TYPES or f.action == "drop" or f.action not in SEVERITY)
    out: list[str] = []
    pos = 0
    for start, end in spans:
        if end <= pos:
            continue  # 已被前一段涵蓋
        out.append(text[pos:max(start, pos)])
        out.append("[REDACTED]")
        pos = end
    out.append(text[pos:])
    return "".join(out)


@dataclass
class _Walk:
    """一次走訪的狀態。archive=True 時同一次偵測也產生封存內容（用原文位置換字）；
    codes 收集實際產生的真代號。"""
    config: Config
    findings: list[dict]
    preview: bool = False
    archive: bool = False
    codes: list[str] | None = None


def _scan(text: str, key: str | None, path: str, w: _Walk, container: bool = False) -> tuple[str, str | None]:
    """container：text 由記錄裡的清單／物件轉成（看原始型別，不看內容長得像不像清單）。
    回傳 (ES 用的文字, 封存用的文字)；不封存時第二個是 None。"""
    found = detect(text, w.config, key=key, container=container)
    redacted, findings = redact(text, found, w.config, preview=w.preview, codes=w.codes)
    w.findings.extend(
        {"path": path, "type": f.type, "detector": f.detector, "action": f.action, "start": f.start, "end": f.end}
        for f in findings
    )
    return redacted, (_archived(text, found) if w.archive else None)


def _unique(name: str, taken: dict) -> str:
    """與同層既有鍵衝突時加 ~2、~3… 避免覆蓋。"""
    if name not in taken:
        return name
    n = 2
    while f"{name}~{n}" in taken:
        n += 1
    return f"{name}~{n}"


def _redact_key(key: str, w: _Walk, taken: dict, arc_taken: dict | None) -> tuple[str, str | None]:
    """鍵名本身也可能是個資；脫敏後若與同層既有鍵衝突，加 ~2、~3… 避免覆蓋。
    回傳 (ES 用的鍵, 封存用的鍵)；封存的鍵只丟棄 drop 與祕密類型的命中，不封存時是 None。"""
    findings = detect(key, w.config)
    new = redact(key, findings, w.config, preview=w.preview, codes=w.codes)[0] if findings else key
    arc = _unique(_archived(key, findings), arc_taken) if arc_taken is not None else None
    return _unique(new, taken), arc


def _card_int(value: int) -> bool:
    """整數可能是卡號：開頭與位數符合某個真實卡別（_CARD_BRANDS），而且 Luhn 通過。
    毫秒時間戳（1 開頭）、雪花 ID（1 開頭，或 Twitter 紀元 19 位 2x 開頭）都不符合。"""
    text = str(value)
    if not text.isdigit() or not any(
        len(text) in lengths and lo <= int(text[:len(str(lo))]) <= hi for lo, hi, lengths in _CARD_BRANDS
    ):
        return False
    return luhn_valid(text)


def _scan_int(value: int, key: str | None, path: str, w: _Walk) -> tuple[int | None, Any]:
    """整數只套用卡號規則（白名單、「不是個資」鍵名照常放行）。遮到時值改成 null，不改 JSON 型別：
    ES 動態 mapping 把整數欄位定成 long，送字串進去會整筆被拒；finding 照常記錄路徑。
    封存保留原本的整數，只有卡號的生效遮法是 drop 時換成 [REDACTED]。"""
    if not _card_int(value):
        return value, value
    text = str(value)
    cards = [f for f in detect(text, w.config, key=key) if f.type == "card_number"]
    # 遮到時值變成 null，算出的代號不會出現在輸出，所以不收進代號清單
    redacted, applied = redact(text, cards, w.config, preview=w.preview)
    w.findings.extend(
        {"path": path, "type": f.type, "detector": f.detector, "action": f.action, "start": f.start, "end": f.end}
        for f in applied
    )
    arc = value if _archived(text, cards) == text else "[REDACTED]"
    return (value if redacted == text else None), arc  # 只記錄、不改文字的動作保留原本的整數


def _archive_copy(value: Any) -> Any:
    """封存用的深拷貝：tuple、set 轉成清單（與 _walk 一致）。"""
    if isinstance(value, dict):
        return {k: _archive_copy(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_archive_copy(v) for v in value]
    return copy.deepcopy(value)


def _walk(value: Any, key: str | None, path: str, w: _Walk) -> tuple[Any, Any]:
    """回傳 (ES 用的值, 封存用的值)；不封存時第二個不使用。"""
    config = w.config
    if isinstance(value, str):
        return _scan(value, key, path, w)
    if isinstance(value, dict):
        result: dict = {}
        arc: dict | None = {} if w.archive else None
        for k, v in value.items():
            ks = str(k)
            out_key, arc_key = _redact_key(ks, w, result, arc)
            sub = f"{path}.{out_key}" if path else out_key
            if ks.lower() in config.allow_fields:
                result[out_key], a = v, _archive_copy(v)
            elif v is not None and not isinstance(v, str) and _sensitive(ks, config):
                # 敏感鍵：任何型別（含子樹）整段轉成字串處理，不再往下走
                # 清單判斷看原始型別：tuple、set 與 _walk 一樣當清單，先轉成 JSON 清單文字
                # （set 的順序每個行程不同，整段不能算成一個代號）
                container = isinstance(v, (dict, list, tuple, set, frozenset))
                if container:
                    data = v if isinstance(v, (dict, list)) else list(v)
                    text = json.dumps(data, ensure_ascii=False, default=str)
                else:
                    text = str(v)
                result[out_key], a = _scan(text, ks, sub, w, container)
                if a == text:  # 封存沒有要丟的：保留原本的型別與內容
                    a = _archive_copy(v)
            else:
                result[out_key], a = _walk(v, ks, sub, w)
            if arc is not None:
                arc[arc_key] = a
        return result, arc
    if isinstance(value, (list, tuple, set, frozenset)):
        pairs = [_walk(v, key, f"{path}.{i}" if path else str(i), w) for i, v in enumerate(value)]
        return [p[0] for p in pairs], [p[1] for p in pairs]
    if isinstance(value, int) and not isinstance(value, bool):
        return _scan_int(value, key, path, w)
    if value is None or isinstance(value, (bool, int, float)):
        return value, value
    # 函式庫使用者可能傳入 bytes 或任意物件（例如 LogRecord.__dict__）：轉成字串後掃描（封存也存字串）
    text = value.decode("utf-8", "replace") if isinstance(value, (bytes, bytearray)) else str(value)
    return _scan(text, key, path, w)


def process(record: dict, config: Config, now: Callable[[], datetime] = utcnow, *, preview: bool = False,
            archive: bool = False) -> Result:
    """preview=True（/scan 用）：假名化只顯示「前綴 + 12 個 *」，不算真代號，dlp.pseudonyms 是空清單。

    dlp.pseudonyms：這筆實際產生的真代號（去重、依出現順序），由 redact 算代號時收集。

    archive=True：另外產生封存內容（Result.archive_record）。來源是原始紀錄，只有生效遮法是 drop 的命中、
    以及祕密類型（SECRET_TYPES，不管設定）的命中換成 [REDACTED]，其他一字不改，不含 dlp 欄位。
    四類祕密都設成 drop 時與 ES 那一軌共用同一次偵測；否則另外用「四類強制 drop」的設定再跑一次
    （例如 cvv 設成不遮時，ES 那一軌根本偵測不到 cvv）。
    """
    findings: list[dict] = []
    codes: list[str] = []
    trusted = {
        k: v for k, v in record.items()
        if k in _TRUSTED_META and isinstance(v, str) and _TRUSTED_META[k].fullmatch(v)
    }
    body = {k: v for k, v in record.items() if k not in trusted}
    one_pass = archive and all(config.builtin.get(t) == "drop" for t in SECRET_TYPES)
    redacted, arc = _walk(body, None, "", _Walk(config, findings, preview, one_pass, codes))
    if archive and not one_pass:
        forced = replace(config, builtin={**config.builtin, **dict.fromkeys(SECRET_TYPES, "drop")})
        _, arc = _walk(body, None, "", _Walk(forced, [], preview=True, archive=True))
    redacted.update(trusted)
    redacted["dlp"] = {
        "findings": findings,
        "pseudonyms": list(dict.fromkeys(codes)),
        "config_version": config.version,
        "processed_at": now().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if archive:
        arc.update(trusted)
    return Result(redacted_record=redacted, archive_record=arc if archive else None, findings=findings)


def _safe_meta(key: str, value: Any, config: Config) -> bool:
    """錯誤記錄只留確定無個資的中繼資料：純量，或短且偵測不到東西的字串。"""
    if value is None or isinstance(value, (bool, int, float)):
        return True
    if not isinstance(value, str) or len(value) > _META_MAX_LEN:
        return False
    try:
        return not detect(value, config, key=key)
    except Exception:
        return False


def error_record(record: dict, exc: BaseException, config: Config) -> dict:
    out = {k: record[k] for k in _META_KEYS if k in record and _safe_meta(k, record[k], config)}
    out[config.message_key] = "[DLP_ERROR]"
    out["dlp"] = {"error": type(exc).__name__, "config_version": config.version}
    return out


def archive_error_record(record: dict, exc: BaseException, config: Config) -> dict:
    """封存用的錯誤紀錄：同 error_record，但不放訊息欄位（不寫 [DLP_ERROR] 佔位字）。"""
    out = error_record(record, exc, config)
    out.pop(config.message_key, None)
    return out
