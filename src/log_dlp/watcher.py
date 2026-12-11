import logging
import os
import threading
import time
from pathlib import Path
from typing import Callable

from .config import Config, ConfigError, default_config, parse_config, read_config_text

log = logging.getLogger("dlp")

MISSING = "檔案不存在"
EMPTY = "設定檔為空"


class ConfigWatcher:
    """每隔 interval 秒檢查設定檔是否變動；載入失敗時沿用上一份有效設定。"""

    def __init__(self, path: str | Path, interval: float = 1.0, clock: Callable[[], float] = time.monotonic):
        self.path = Path(path)
        self.interval = interval
        self._clock = clock
        self._config = default_config()
        self._loaded = False
        self._sig: tuple[int, int, int] | None = None
        self.error: str | None = None
        self._lock = threading.Lock()  # current() 會被執行緒池同時呼叫
        self._reload()
        self._checked = clock()

    def _signature(self) -> tuple[int, int, int] | None:
        try:
            st = os.stat(self.path)
        except OSError:
            return None
        # st_ino 讓「另存再改名」即使時間戳解析度不足也看得出來
        return (st.st_mtime_ns, st.st_size, st.st_ino)

    def _reload(self) -> None:
        sig = self._signature()
        self._sig = sig
        if sig is None:
            self._fail(MISSING)
            return
        try:
            text = read_config_text(self.path)
            # 編輯器存到一半截成空檔：已有有效設定時不退回預設值
            if self._loaded and not text.strip():
                self._fail(EMPTY)
                return
            config = parse_config(text)
        except ConfigError as e:
            self._fail(str(e))
            return
        except Exception as e:
            self._fail(type(e).__name__)
            return
        self._config, self._loaded, self.error = config, True, None

    def _fail(self, reason: str) -> None:
        self.error = reason
        log.warning("設定檔載入失敗，沿用版本 %s：%s", self._config.version, reason)

    def current(self) -> Config:
        with self._lock:
            now = self._clock()
            if now - self._checked >= self.interval:
                self._checked = now
                if self._signature() != self._sig:
                    self._reload()
            return self._config
