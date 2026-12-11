"""查代號：換算紀錄與次數上限。

- 換算紀錄（history/lookups.jsonl）每行一筆 {"time": 含時區的時間, "type": 類型, "ok": 成功與否}，
  不記號碼、不記代號。寫不進去時丟 OSError，呼叫端不回代號（fail-closed）。
- 次數上限：滑動視窗，同一個閘門程序內所有人共用。能大量換算就能把所有可能的號碼算成
  「代號 → 號碼」對照表，假名化就失效了。被擋下的請求不佔名額，免得一直送就永遠解不開。
"""
import json
import logging
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Callable

from ..config import Config
from .jsonl import append_line_fsync, recent_jsonl
from .store import _local_now
from .view import SECRET_TYPES, TYPE_LABELS

log = logging.getLogger("dlp")

FILE_NAME = "lookups.jsonl"
WINDOW_SECONDS = 60.0


def pseudonym_types(cfg: Config) -> list[tuple[str, str]]:
    """目前實際以假名化處理的類型（類型代號, 畫面名稱）：生效的遮法是 hmac 且有前綴。
    祕密類型（密碼等）不列；暫停的內建類型生效遮法是 off，不列；自訂號碼選了假名化但沒填前綴的也不列（實際以整段遮掉代替）。"""
    types = [(name, TYPE_LABELS.get(name, name)) for name, action in cfg.builtin.items()
             if action == "hmac" and name in cfg.hmac_prefix and name not in SECRET_TYPES]
    types += [(rule.name, rule.name) for rule in cfg.custom
              if rule.action == "hmac" and rule.prefix is not None and rule.name in cfg.hmac_prefix]
    return types


class LookupLog:
    def __init__(self, path: str | Path, *, clock: Callable[[], datetime] = _local_now):
        self.path = Path(path)
        self._clock = clock
        self._lock = threading.Lock()

    def record(self, type_: str, ok: bool) -> None:
        """追加一筆紀錄；寫不進去時丟 OSError。"""
        line = json.dumps({"time": self._clock().isoformat(timespec="seconds"), "type": type_, "ok": ok},
                          ensure_ascii=False)
        append_line_fsync(self.path, line.encode("utf-8") + b"\n", self._lock)

    def recent(self, n: int = 50) -> list[dict]:
        """最近 n 筆，新的在前；讀不懂的行略過。檔案不存在回空清單，讀不到丟 OSError。"""
        return recent_jsonl(self.path, n, _lookup_entry)


def _lookup_entry(e: dict) -> dict | None:
    if isinstance(e.get("time"), str) and isinstance(e.get("type"), str) and isinstance(e.get("ok"), bool):
        return {"time": e["time"], "type": e["type"], "ok": e["ok"]}
    return None


class RateLimit:
    def __init__(self, per_minute: int = 30, *, clock: Callable[[], float] = time.monotonic):
        self.per_minute = per_minute
        self._clock = clock
        self._times: deque[float] = deque()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        with self._lock:
            now = self._clock()
            while self._times and now - self._times[0] >= WINDOW_SECONDS:
                self._times.popleft()
            if len(self._times) >= self.per_minute:
                return False
            self._times.append(now)
            return True
