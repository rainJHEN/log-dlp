import re

_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

PATTERNS: dict[str, re.Pattern] = {
    # 字母不分大小寫：使用者常輸入小寫的身分證／居留證字號
    "tw_id": re.compile(r"(?<![A-Za-z0-9])[A-Za-z][12]\d{8}(?![A-Za-z0-9])"),
    "arc_id": re.compile(r"(?<![A-Za-z0-9])[A-Za-z][89A-Da-d]\d{8}(?![A-Za-z0-9])"),
    "phone": re.compile(r"(?<!\d)(?:\+886[-\s]?|0)9\d{2}[-\s]?\d{3}[-\s]?\d{3}(?!\d)"),
    "email": re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"),
    "card_number": re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)"),
    "jwt": re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    "api_key": re.compile(
        r"(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
        r"|AKIA[0-9A-Z]{16}"
        # 私鑰涵蓋到對應的 END 行；沒有 END 就到文字結尾
        r"|(?s:-----BEGIN (?P<pk>[A-Z ]*)PRIVATE KEY-----.*?(?:-----END (?P=pk)PRIVATE KEY-----|\Z))"
    ),
    "ip": re.compile(rf"(?<![\d.]){_OCTET}(?:\.{_OCTET}){{3}}(?!\d)"),
    # 統一編號：前後不接英數字（order12345678、9 位數字中的 8 位都不算）；\d 含全形數字，邊界也要排除
    "ubn": re.compile(r"(?<![A-Za-z\d])\d{8}(?![A-Za-z\d])"),
}

# 開啟檢查碼時的卡號候選：以單一空白／- 相連的整串數字（不限長度），再由 card_spans 找出卡號
CARD_RUN = re.compile(r"(?<!\d)\d(?:[ -]?\d)*(?!\d)")

# 依寫入順序列出；KEYWORDS 給比對用，KEYWORD_WORDS 給設定（暫停內建欄位名稱）與畫面用，順序固定
_KEYWORD_LISTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("password", ("password", "passwd", "pwd", "pass")),
    ("cvv", ("cvv", "cvc", "cvv2", "security_code")),
    ("api_key", ("api_key", "apikey", "secret", "client_secret", "authorization",
                 "token", "access_token", "refresh_token", "auth_token")),
)
KEYWORDS: dict[str, frozenset[str]] = {t: frozenset(ws) for t, ws in _KEYWORD_LISTS}
KEYWORD_WORDS: dict[str, str] = {w: t for t, ws in _KEYWORD_LISTS for w in ws}

# 欄位名稱切段：new_password、x-api-key 這類帶前綴或連字號的名稱也認得
_SEGMENT = re.compile(r"[-_.\s]+")
_WHOLE_ONLY = frozenset({"pass"})  # 太短、太常出現在別的字裡（boarding_pass），只認整個名稱


# 與 context.normalize_key 相同的正規化（去掉分隔符、只轉 ASCII 大小寫）。
# context.py 會 import 本檔的 KEYWORD_WORDS，這裡若反向 import context 會循環匯入，所以放一份一樣的實作
_NORM_SEP = re.compile(r"[_\-.\s　]+", re.ASCII)  # 再補上全形空白（re.ASCII 的 \s 不含 U+3000）
_NORM_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _normalize(name: str) -> str:
    return _NORM_SEP.sub("", name).translate(_NORM_LOWER)


def keyword_type(key: str, off: frozenset[str] = frozenset()) -> str | None:
    """內建敏感字眼：先比對整個名稱；沒中再看最後一段，或最後兩段相連（a_b 與 ab 都試）。

    off：正規化後、被暫停的內建欄位名稱，兩種比對都跳過（暫停 api_key 時 apikey 也一起停，正規化後相同）。"""
    k = key.lower()
    for type_, names in KEYWORDS.items():
        if k in names and _normalize(k) not in off:
            return type_
    parts = [p for p in _SEGMENT.split(k) if p]
    if not parts:
        return None
    tails = parts[-1:] if len(parts) < 2 else [parts[-1], f"{parts[-2]}_{parts[-1]}", parts[-2] + parts[-1]]
    for type_, names in KEYWORDS.items():
        if any(t in names and t not in _WHOLE_ONLY and _normalize(t) not in off for t in tails):
            return type_
    return None
