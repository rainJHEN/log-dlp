"""換算紀錄與調閱紀錄共用的 JSONL 讀寫：追加一行並 fsync、從尾端讀最近幾筆。"""
import json
import os
import threading
from pathlib import Path
from typing import Callable

_BINARY = getattr(os, "O_BINARY", 0)


def append_line_fsync(path: Path, data: bytes, lock: threading.Lock) -> None:
    """追加一行（data 以換行結尾）並 fsync 才回傳；寫不進去丟 OSError。"""
    with lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | _BINARY, 0o644)
        with os.fdopen(fd, "r+b") as f:
            size = f.seek(0, os.SEEK_END)
            if size:
                f.seek(size - 1)
                if f.read(1) != b"\n":  # 上一行損壞沒有換行時，別黏在一起
                    data = b"\n" + data
            f.write(data)
            f.flush()
            os.fsync(f.fileno())


def recent_jsonl(path: Path, n: int, accept: Callable[[dict], dict | None]) -> list[dict]:
    """最近 n 筆，新的在前；讀不懂的行、不是物件或 accept 回 None 的行略過。
    檔案不存在回空清單，讀不到丟 OSError。"""
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return []
    items: list[dict] = []
    for line in reversed(raw.split(b"\n")):
        if len(items) >= n:
            break
        if not line.strip():
            continue
        try:
            e = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            continue
        if isinstance(e, dict) and (item := accept(e)) is not None:
            items.append(item)
    return items
