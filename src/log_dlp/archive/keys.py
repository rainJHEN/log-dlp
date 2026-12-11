"""封存用的金鑰：AES-256-GCM 金鑰、Ed25519 簽章私鑰、主管存取碼。

金鑰值絕不能出現在例外訊息、log 或 repr 裡；錯誤訊息只說環境變數名稱。
"""
import os
from dataclasses import dataclass, field
from typing import Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from log_dlp.config import Config, ConfigError

KEY_BYTES = 32
SUPERVISOR_TOKEN_ENV = "DLP_SUPERVISOR_TOKEN"
SUPERVISOR_TOKEN_MIN_LEN = 24


@dataclass(frozen=True)
class ArchiveKeys:
    aes: bytes = field(repr=False)
    signing: Ed25519PrivateKey = field(repr=False)

    def public_key(self) -> Ed25519PublicKey:
        return self.signing.public_key()


def _read_hex_key(name: str, env: Mapping[str, str]) -> bytes:
    """讀 64 個 hex 字元的金鑰；格式不對時訊息只含變數名稱，不回顯值。"""
    message = f"環境變數 {name} 必須是 {KEY_BYTES * 2} 個 hex 字元（{KEY_BYTES} bytes）"
    value = env.get(name) or ""
    if len(value) != KEY_BYTES * 2:
        raise ConfigError(message)
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise ConfigError(message) from None
    if len(raw) != KEY_BYTES:  # fromhex 會略過空白，長度要再確認
        raise ConfigError(message)
    return raw


def load_archive_keys(cfg: Config, env: Mapping[str, str] | None = None) -> ArchiveKeys:
    """從環境變數讀封存金鑰與簽章私鑰（變數名稱來自設定檔 secrets）。"""
    source = os.environ if env is None else env
    aes = _read_hex_key(cfg.archive_key_env, source)
    seed = _read_hex_key(cfg.archive_signing_key_env, source)
    return ArchiveKeys(aes=aes, signing=Ed25519PrivateKey.from_private_bytes(seed))


def supervisor_token(env: Mapping[str, str] | None = None) -> str | None:
    """主管存取碼：沒設或少於 24 個字元視同沒有（主管頁不開放）。"""
    value = (os.environ if env is None else env).get(SUPERVISOR_TOKEN_ENV)
    if not value or len(value) < SUPERVISOR_TOKEN_MIN_LEN:
        return None
    return value
