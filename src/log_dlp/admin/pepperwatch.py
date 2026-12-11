"""偵測金鑰被換掉：記下金鑰的指紋（不是金鑰本身），之後每次比對。

- 第一次讀到金鑰（還沒有紀錄）：直接記下，回 "ok"。
- 與紀錄不同：回 "changed"，一直到有人在設定畫面確認（acknowledge）才改記新指紋。
- 沒有金鑰：回 "missing"，不動紀錄、不算換過。
- 紀錄檔存在但讀不出指紋（損壞）：當作換過（回 "changed"），確認後才覆寫；只有檔案不存在才算第一次。
- 紀錄寫不進去時照樣回答（不讓閘門起不來），只記一行警告。
"""
import json
import logging
import threading
from pathlib import Path

from ..pseudonym import fingerprint
from .store import _write_atomic

log = logging.getLogger("dlp")

FILE_NAME = "pepper.json"
_UNREADABLE = ""  # 紀錄檔存在但讀不出指紋


class PepperWatch:
    def __init__(self, directory: str | Path):
        self.path = Path(directory) / FILE_NAME
        self._lock = threading.Lock()
        self._warned: set[str] = set()

    def _warn_once(self, message: str, *args) -> None:
        # /healthz 每次都會問，同一種警告只記一次
        if message not in self._warned:
            self._warned.add(message)
            log.warning(message, *args)

    def _recorded(self) -> str | None:
        """記下的指紋；檔案不存在回 None，存在但讀不出指紋回 _UNREADABLE。"""
        try:
            data = json.loads(self.path.read_bytes().decode("utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, UnicodeDecodeError, ValueError, RecursionError) as e:
            self._warn_once("讀取金鑰指紋紀錄失敗，當作金鑰換過了：%s", type(e).__name__)
            return _UNREADABLE
        value = data.get("fingerprint") if isinstance(data, dict) else None
        if not isinstance(value, str) or not value:
            self._warn_once("金鑰指紋紀錄格式不正確，當作金鑰換過了")
            return _UNREADABLE
        return value

    def _record(self, value: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _write_atomic(self.path, json.dumps({"fingerprint": value}).encode("utf-8"))

    def status(self, pepper: str | None) -> str:
        if not pepper:
            return "missing"
        current = fingerprint(pepper)
        with self._lock:
            recorded = self._recorded()
            if recorded is None:
                try:
                    self._record(current)
                except OSError as e:
                    self._warn_once("無法寫入金鑰指紋紀錄，這次無法偵測金鑰是否被換掉：%s", type(e).__name__)
                return "ok"
        return "ok" if recorded == current else "changed"

    def acknowledge(self, pepper: str) -> None:
        """確認金鑰已更換：改記新金鑰的指紋。寫不進去時丟 OSError。"""
        with self._lock:
            self._record(fingerprint(pepper))
