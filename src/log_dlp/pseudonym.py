"""假名化：把號碼換成固定的代號（只用標準函式庫）。

代號 = 前綴 + HMAC-SHA256(金鑰, 類型名稱 + ":" + 正規化後的號碼) 的前 12 碼（16 進位小寫）。
金鑰與訊息都用 UTF-8 編碼（surrogatepass：JSON 裡單獨的代理字元也能換算；一般字串的結果不變）。

正規化（上線後不能改，改了等於所有代號都變）：
- 所有類型：先 NFKC（全形轉半形），再去掉前後空白。
- phone：只留 ASCII 數字 0-9；以 "8860" 開頭時去掉 "886"；否則以 "886" 開頭且共 12 位時，
  把 "886" 換成 "0"。其他情況（例如 11 位的 886…）原樣保留。
- email：只把 A-Z 轉成 a-z，其他字元（點、非 ASCII 字母）不動。
- 其他所有類型（含自訂）：去掉所有空白（str.isspace）與所有連字號類符號
  （Unicode 類別 Pd，加上減號 U+2212），再只把 a-z 轉成 A-Z。
大小寫只轉 ASCII，避免 ß→SS、ı→I 之類的轉換讓不同號碼撞在一起。
"""
import hashlib
import hmac
import unicodedata

CODE_LEN = 12
_FINGERPRINT_MSG = "log-dlp pepper fingerprint v1"
_FINGERPRINT_LEN = 16
_UPPER = str.maketrans("abcdefghijklmnopqrstuvwxyz", "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
_MINUS_SIGN = "−"


def _hmac_hex(pepper: str, message: str) -> str:
    return hmac.new(pepper.encode("utf-8", "surrogatepass"), message.encode("utf-8", "surrogatepass"),
                    hashlib.sha256).hexdigest()


def _is_dash(c: str) -> bool:
    return c == _MINUS_SIGN or unicodedata.category(c) == "Pd"


def normalize(type_: str, value: str) -> str:
    """全形轉半形、去掉前後空白，再依類型整理成固定寫法。"""
    text = unicodedata.normalize("NFKC", value).strip()
    if type_ == "phone":
        digits = "".join(c for c in text if "0" <= c <= "9")
        if digits.startswith("8860"):
            return digits[3:]
        if digits.startswith("886") and len(digits) == 12:
            return "0" + digits[3:]
        return digits
    if type_ == "email":
        return text.translate(_LOWER)
    return "".join(c for c in text if not c.isspace() and not _is_dash(c)).translate(_UPPER)


def pseudonym(pepper: str, type_: str, value: str, prefix: str) -> str:
    return prefix + _hmac_hex(pepper, type_ + ":" + normalize(type_, value))[:CODE_LEN]


def fingerprint(pepper: str) -> str:
    """金鑰的指紋：用來判斷金鑰有沒有換，本身不洩漏金鑰。"""
    return _hmac_hex(pepper, _FINGERPRINT_MSG)[:_FINGERPRINT_LEN]
