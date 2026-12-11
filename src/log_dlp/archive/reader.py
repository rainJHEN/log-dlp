"""封存讀取：依封存編號找出並解密紀錄（主管調閱用）。

先掃日期落在 [start 前一天, end 後一天] 的日期檔（檔名是寫入當下的本機日期，和 log 的 date
可能差到跨日）；還沒找到的編號再翻其他日期檔（閘門停機幾天後 Fluent Bit 補送的 log，
會寫進很多天後的檔）。同一個編號可能有多行（Fluent Bit 重送），取第一個能解開的。
"""
import base64
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keys import ArchiveKeys
from .writer import DAY_FILE_RE, aad


@dataclass
class Found:
    id: str
    content: dict | None
    kind: str
    ok: bool
    file: str | None = field(default=None, compare=False)  # 所在的日期檔名


def _local_date(t: datetime) -> date:
    return t.astimezone().date()


def day_files_between(directory: Path, first: date, last: date) -> list[Path]:
    """日期落在 [first, last] 的日期檔，舊的在前。"""
    lo, hi = f"{first.isoformat()}.jsonl", f"{last.isoformat()}.jsonl"
    files = [p for p in directory.iterdir() if p.is_file() and DAY_FILE_RE.match(p.name) and lo <= p.name <= hi]
    return sorted(files, key=lambda p: p.name)


def _decrypt(aes: AESGCM, row: dict) -> dict | None:
    try:
        nonce = base64.b64decode(row["nonce"], validate=True)
        ct = base64.b64decode(row["ct"], validate=True)
        plain = aes.decrypt(nonce, ct, aad(row["id"], row["seq"]))
        content = json.loads(plain.decode("utf-8"))
    except (InvalidTag, KeyError, TypeError, ValueError, RecursionError):
        return None
    return content if isinstance(content, dict) else None


def read_records(dir: str | Path, keys: ArchiveKeys, ids: set[str], start: datetime,
                 end: datetime) -> dict[str, Found]:
    """找出 ids 對應的紀錄並解密；GCM 驗不過的 ok=False、content=None，沒找到的 id 不在結果裡。
    同一個編號有多列時：有解得開的 record 就回第一筆解得開的 record（先處理失敗封存成 error、
    重送成功才補進 record 的情況，要看到原文）；沒有的話回第一筆解得開的 error；都解不開回第一筆。"""
    directory = Path(dir)
    if not ids or not directory.is_dir():
        return {}
    aes = AESGCM(keys.aes)
    found: dict[str, Found] = {}
    first = _local_date(start) - timedelta(days=1)
    last = _local_date(end) + timedelta(days=1)
    window = day_files_between(directory, first, last)
    for path in window:
        _scan(path, aes, ids, found)
    rest = {i for i in ids if not _done(found.get(i))}  # 解不開的、只找到 error 的，再找有沒有重送的 record
    if rest:
        scanned = {p.name for p in window}
        others = sorted((p for p in directory.iterdir()
                         if p.is_file() and DAY_FILE_RE.match(p.name) and p.name not in scanned),
                        key=lambda p: p.name)
        for path in others:
            _scan(path, aes, rest, found)
    return found


def _done(f: Found | None) -> bool:
    """已經找到最好的結果（解得開的 record），不必再找。"""
    return f is not None and f.ok and f.kind == "record"


def _scan(path: Path, aes: AESGCM, ids: set[str], found: dict[str, Found]) -> None:
    with open(path, "rb") as f:
        for raw in f:
            try:
                row = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                continue
            if not isinstance(row, dict) or row.get("kind") not in ("record", "error"):
                continue
            id_ = row.get("id")
            if not isinstance(id_, str) or id_ not in ids or _done(found.get(id_)):
                continue
            if row["kind"] == "error" and id_ in found and found[id_].ok:
                continue  # 已有解得開的 error，只等 record
            content = _decrypt(aes, row)
            if content is not None:
                found[id_] = Found(id=id_, content=content, kind=row["kind"], ok=True, file=path.name)
            elif id_ not in found:
                found[id_] = Found(id=id_, content=None, kind=row["kind"], ok=False, file=path.name)
