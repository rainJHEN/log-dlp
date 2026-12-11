"""設定檔存檔與版本紀錄：寫檔不留半成品、記下每一版快照、偵測衝突與手動修改。"""
import hashlib
import json
import logging
import os
import tempfile
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable

from ..config import parse_config

log = logging.getLogger("dlp")

INITIAL_SUMMARY = "最初的設定"
MANUAL_SUMMARY = "設定檔被手動修改"
UNREADABLE = "無法讀取設定檔或版本紀錄"
UNWRITABLE = "無法寫入設定檔或版本紀錄，設定沒有改變；請確認設定資料夾可以寫入"
_BINARY = getattr(os, "O_BINARY", 0)


@dataclass(frozen=True)
class VersionInfo:
    number: int
    time: str
    summary: str
    source: str  # "initial" | "admin" | "manual" | "revert"


class Conflict(Exception):
    """設定在載入後已被改過。"""


class StoreUnavailable(Exception):
    """設定檔或版本紀錄無法讀寫。"""


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _local_now() -> datetime:
    return datetime.now().astimezone()


def _write_atomic(path: Path, data: bytes, mode: int | None = None) -> None:
    """寫到同目錄暫存檔再改名，讀的人只會看到舊檔或完整的新檔。"""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if mode is not None:
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class ConfigStore:
    def __init__(self, path: str | Path, *, clock: Callable[[], datetime] = _local_now):
        self.path = Path(path)
        self.dir = self.path.parent / "history"
        self.index = self.dir / "index.jsonl"
        self._clock = clock
        self._lock = threading.Lock()

    # ---- 讀取 ----
    def _read_text(self) -> str:
        try:
            # 不做換行轉換，快照與 etag 都以檔案原樣為準
            return self.path.read_bytes().decode("utf-8")
        except FileNotFoundError:
            return ""
        except (OSError, UnicodeDecodeError) as e:
            log.warning("讀取設定檔失敗：%s", type(e).__name__)
            raise StoreUnavailable(UNREADABLE) from None

    def current(self) -> tuple[str, str]:
        text = self._read_text()
        return text, _sha(text)[:16]

    def _entries(self) -> list[dict]:
        try:
            raw = self.index.read_bytes()
        except FileNotFoundError:
            return []
        except OSError as e:
            log.warning("讀取版本紀錄失敗：%s", type(e).__name__)
            raise StoreUnavailable(UNREADABLE) from None
        entries = []
        for i, line in enumerate(raw.split(b"\n"), 1):
            if not line.strip():
                continue
            try:
                e = json.loads(line.decode("utf-8"))
                ok = (isinstance(e, dict) and type(e.get("number")) is int and e["number"] > 0
                      and all(isinstance(e.get(k), str) for k in ("time", "summary", "source", "sha")))
            except (UnicodeDecodeError, ValueError):
                ok = False
            if not ok:
                log.warning("版本紀錄第 %d 行無法讀取，略過", i)
                continue
            entries.append(e)
        return entries

    def history(self) -> list[VersionInfo]:
        infos = [VersionInfo(e["number"], e["time"], e["summary"], e["source"]) for e in self._entries()]
        return sorted(infos, key=lambda v: v.number, reverse=True)

    def _snapshot_path(self, number: int) -> Path:
        return self.dir / f"{number:04d}.yaml"

    def snapshot(self, number: int) -> str:
        if not any(e["number"] == number for e in self._entries()):
            raise KeyError(number)
        try:
            return self._snapshot_path(number).read_bytes().decode("utf-8")
        except FileNotFoundError:
            raise KeyError(number) from None
        except (OSError, UnicodeDecodeError) as e:
            log.warning("讀取版本快照失敗：%s", type(e).__name__)
            raise StoreUnavailable(UNREADABLE) from None

    # ---- 寫入 ----
    def save(self, text: str, etag: str, summary: str, source: str = "admin") -> VersionInfo:
        parse_config(text, env={})  # 不合法就丟 ConfigError，什麼都不寫
        with self._lock:
            return self._save_locked(text, etag, summary, source)

    def revert(self, number: int, etag: str) -> VersionInfo:
        with self._lock:
            text = self.snapshot(number)
            parse_config(text, env={})
            return self._save_locked(text, etag, f"回到第 {number} 版", "revert")

    def _save_locked(self, text: str, etag: str, summary: str, source: str) -> VersionInfo:
        current, current_etag = self.current()
        if etag != current_etag:
            raise Conflict("設定剛被改過，請重新整理再改")
        entries = self._entries()
        pending: list[tuple[str, str, str]] = []
        if not entries:
            pending.append((current, INITIAL_SUMMARY, "initial"))
        elif max(entries, key=lambda e: e["number"])["sha"] != _sha(current):
            pending.append((current, MANUAL_SUMMARY, "manual"))
        pending.append((text, summary, source))

        number = max((e["number"] for e in entries), default=0)
        written: list[Path] = []
        index_size: int | None = None
        try:
            self.dir.mkdir(parents=True, exist_ok=True)
            index_size = self.index.stat().st_size if self.index.exists() else 0
            lines, info = [], None
            for snap_text, snap_summary, snap_source in pending:
                number += 1
                info = VersionInfo(number, self._clock().isoformat(timespec="seconds"), snap_summary, snap_source)
                snap = self._snapshot_path(number)
                _write_atomic(snap, snap_text.encode("utf-8"))
                written.append(snap)
                lines.append(json.dumps({"number": info.number, "time": info.time, "summary": info.summary,
                                         "source": info.source, "sha": _sha(snap_text)}, ensure_ascii=False))
            self._append_index(lines, index_size)
            mode = None
            try:
                mode = self.path.stat().st_mode & 0o777
            except FileNotFoundError:
                pass
            _write_atomic(self.path, text.encode("utf-8"), mode)  # 設定檔最後才換
        except OSError as e:
            log.warning("設定存檔失敗：%s", type(e).__name__)
            self._rollback(written, index_size)
            raise StoreUnavailable(UNWRITABLE) from None
        return info

    def _append_index(self, lines: list[str], size: int) -> None:
        data = "\n".join(lines).encode("utf-8") + b"\n"
        if size:
            with self.index.open("rb") as f:
                f.seek(size - 1)
                if f.read(1) != b"\n":  # 上一行損壞沒有換行時，別黏在一起
                    data = b"\n" + data
        fd = os.open(self.index, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _BINARY, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    def _rollback(self, written: list[Path], index_size: int | None) -> None:
        for p in written:
            try:
                p.unlink()
            except OSError:
                pass
        if index_size is not None:
            try:
                if self.index.exists() and self.index.stat().st_size != index_size:
                    os.truncate(self.index, index_size)
            except OSError as e:
                log.warning("版本紀錄還原失敗：%s", type(e).__name__)
