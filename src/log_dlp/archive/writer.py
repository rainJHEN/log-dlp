"""封存寫入：AES-256-GCM 加密、跨檔雜湊鏈、按日分檔、Ed25519 簽章錨點、重啟接續。

格式見設計文件（封存檔格式）。重點：
- 每天一個 YYYY-MM-DD.jsonl（看寫入當下的本機時間），一行一筆，\\n 結尾，整批寫完 fsync 才算數。
- 鏈的是密文那一行：hash = sha256(prev ‖ 本行去掉 hash 的 canonical JSON)，驗鏈不需要封存金鑰。
- 一批寫到一半失敗：記憶體裡的鏈尾不前進，檔案盡量截回這批之前的大小；截不回去就停用這個
  writer（之後每次 append 都失敗），重啟閘門時由接續規則處理。
- 錨點：每次 append 結束時檢查；錨點寫不進去不讓這批失敗（資料已落地），下次 append 再試。
- 不重複封存：ES 寫不進去時 Fluent Bit 會重送整批，封存已經寫過的那幾筆不再寫。編號（id）是原始 log
  內容的雜湊，相同編號＝內容一字不差。只記最近 DEDUPE_DAYS 天（今天與前一天的日期檔）的編號，
  啟動時從這兩個檔讀回（只讀明文的 id、kind 欄位，不解密），換日時淘汰更早的；fsync 成功才記住。
  record 可以蓋過 error：只封存過 error（處理失敗，沒有原文）的編號，重送時處理成功仍會寫入 record；
  已封存過 record 的什麼都跳過，error 遇到已封存過的任何種類都跳過。
"""
import base64
import hashlib
import json
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Literal

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keys import ArchiveKeys

VERSION = 1
ZERO_HASH = "0" * 64
ANCHOR_FILE = "anchors.jsonl"
TRUNCATED_NOTE = "truncated-partial-line"
TRUNCATED_ANCHOR_NOTE = "truncated-partial-anchor"
RESTART_PREFIX = "restart-chain:"
DEDUPE_DAYS = 2  # 記住最近幾天（以日期檔為單位：今天與前一天）封存過的編號，重送的同一份 log 不再封存
_BINARY = getattr(os, "O_BINARY", 0)
DAY_FILE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\.jsonl$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_CORRUPT = "封存的最後一筆驗不過（{name}），可能被改過或損壞；確認原因後，請用 log-dlp archive restart-chain 開新鏈"


class ArchiveError(Exception):
    """封存寫不進去或接不上原本的鏈。訊息白話，不含紀錄內容與金鑰。"""


@dataclass(frozen=True)
class Entry:
    id: str
    kind: Literal["record", "error"]
    content: dict
    date: float | None


@dataclass(frozen=True)
class Anchor:
    seq: int
    hash: str
    time: str
    sig: str

    def to_json(self) -> dict:
        return {"v": VERSION, "seq": self.seq, "hash": self.hash, "time": self.time, "sig": self.sig}


def _local_now() -> datetime:
    return datetime.now().astimezone()


def _canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def line_hash(row: dict) -> str:
    """本行 hash：sha256(prev 的 bytes ‖ 本行去掉 hash 的 canonical JSON)。"""
    body = {k: v for k, v in row.items() if k != "hash"}
    return hashlib.sha256(bytes.fromhex(row["prev"]) + _canonical(body)).hexdigest()


def aad(id_: str | None, seq: int) -> bytes:
    """AES-GCM 的附加驗證資料：綁住封存編號與鏈上位置，密文搬到別筆或別的位置就解不開。"""
    return f"log-dlp-archive-v1|{id_}|{seq}".encode("utf-8")


def anchor_message(seq: int, hash_: str) -> bytes:
    return f"log-dlp-anchor-v1|{seq}|{hash_}".encode("utf-8")


def _encode_row(row: dict) -> bytes:
    return json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"


def _note_row(seq: int, prev: str, text: str) -> dict:
    row = {"v": VERSION, "seq": seq, "kind": "note", "id": None, "date": None,
           "nonce": None, "ct": None, "text": text, "prev": prev}
    row["hash"] = line_hash(row)
    return row


def _parse_row(raw: bytes) -> dict | None:
    """解析一行並確認格式與 hash 都對；不對回 None。"""
    try:
        row = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(row, dict) or row.get("v") != VERSION:
        return None
    seq, prev, h = row.get("seq"), row.get("prev"), row.get("hash")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        return None
    if not (isinstance(prev, str) and _HEX64.match(prev) and isinstance(h, str) and _HEX64.match(h)):
        return None
    if line_hash(row) != h:
        return None
    return row


def is_restart(row: dict) -> bool:
    return row.get("kind") == "note" and isinstance(row.get("text"), str) and row["text"].startswith(RESTART_PREFIX)


def _day_files(directory: Path) -> list[Path]:
    """日期檔，新的在前；空檔略過（寫失敗截回 0 的檔案）。"""
    files = [p for p in directory.iterdir() if p.is_file() and DAY_FILE_RE.match(p.name)]
    return [p for p in sorted(files, key=lambda p: p.name, reverse=True) if p.stat().st_size > 0]


def _read_tail(path: Path, n: int, chunk: int = 65536) -> tuple[list[bytes], int]:
    """從檔尾往回讀：回傳（最後至多 n 行完整的行（不含 \\n，舊到新），檔尾沒換行的殘段長度）。"""
    with open(path, "rb") as f:
        size = f.seek(0, os.SEEK_END)
        pos, buf = size, b""
        while pos > 0 and buf.count(b"\n") <= n:
            step = min(chunk, pos)
            pos -= step
            f.seek(pos)
            buf = f.read(step) + buf
    partial = len(buf) - (buf.rfind(b"\n") + 1)
    complete = buf[: len(buf) - partial]
    lines = complete.split(b"\n")[:-1] if complete else []
    if pos > 0:  # 最前面那段可能是被切開的行
        lines = lines[1:]
    return lines[-n:], partial


def _cut_tail(path: Path, partial: int) -> None:
    size = path.stat().st_size
    fd = os.open(path, os.O_RDWR | _BINARY)
    try:
        os.ftruncate(fd, size - partial)
        os.fsync(fd)
    finally:
        os.close(fd)


def _truncate_partial(path: Path, partial: int) -> None:
    _cut_tail(path, partial)
    print(f"封存檔 {path.name} 最後一行沒寫完（上次寫到一半就中斷），已截掉那一行並在封存裡記下標記；"
          "那一批當時沒有回覆成功，Fluent Bit 會重送。", flush=True)


def _append_bytes(path: Path, data: bytes) -> None:
    """追加並 fsync；失敗時盡量截回寫之前的大小再丟出原本的 OSError。
    截不回去時丟 _Dirty，表示檔尾可能留著半批。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | _BINARY, 0o644)
    try:
        size = os.lseek(fd, 0, os.SEEK_END)
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        except OSError:
            try:
                os.ftruncate(fd, size)
            except OSError:
                raise _Dirty() from None
            try:
                os.fsync(fd)
            except OSError:
                pass  # 截斷已生效（至少在快取裡），重啟時接續規則會再檢查
            raise
    finally:
        os.close(fd)


class _Dirty(Exception):
    pass


def _find_tail(directory: Path) -> tuple[Path | None, list[bytes], int]:
    """最新的非空日期檔、它最後兩行完整的行、檔尾殘段長度。"""
    files = _day_files(directory)
    if not files:
        return None, [], 0
    lines, partial = _read_tail(files[0], 2)
    return files[0], lines, partial


def _previous_last_row(directory: Path, latest: Path) -> tuple[bytes | None, Path | None]:
    """latest 之前那個檔的最後一行（latest 只有一行時拿來驗 prev）。"""
    for p in _day_files(directory):
        if p.name < latest.name:
            lines, _ = _read_tail(p, 1)
            return (lines[-1] if lines else None), p
    return None, None


def _remember(kinds: dict[str, str], id_: str, kind: str) -> None:
    """記下封存過的種類；record 蓋過 error，error 不蓋過 record。"""
    if kinds.get(id_) != "record":
        kinds[id_] = kind


class ArchiveWriter:
    def __init__(self, dir: str | Path, keys: ArchiveKeys, *, clock: Callable[[], datetime] = _local_now,
                 every: int = 100, seconds: float = 60.0):
        self.dir = Path(dir)
        self._aes = AESGCM(keys.aes)
        self._signing = keys.signing
        self._clock = clock
        self._every = every
        self._seconds = seconds
        self._lock = threading.Lock()
        self._broken = False
        self.dir.mkdir(parents=True, exist_ok=True)
        notes = [TRUNCATED_NOTE] if self._resume() else []
        if self._truncate_partial_anchor():
            notes.append(TRUNCATED_ANCHOR_NOTE)
        self._anchor_seq, self._anchor_time = self._last_anchor()
        self._seen: dict[str, dict[str, str]] = {}  # 日期 → {那天封存過的編號: 種類}
        self._load_seen()
        if notes:
            seq, prev = self._tail
            rows = []
            for text in notes:
                rows.append(_note_row(seq, prev, text))
                seq, prev = seq + 1, rows[-1]["hash"]
            self._write_rows(rows)

    @property
    def tail(self) -> tuple[int, str]:
        """（下一個 seq, 最後一行的 hash）。"""
        return self._tail

    def _resume(self) -> bool:
        """從最新的日期檔讀出鏈尾；回傳是否截掉了殘行。"""
        latest, lines, partial = _find_tail(self.dir)
        if latest is None:
            self._tail = (0, ZERO_HASH)
            return False
        if partial:
            _truncate_partial(latest, partial)
            if not lines:  # 這個檔只有那段殘行，往前一個檔找鏈尾
                return self._resume() or True
        last = _parse_row(lines[-1])
        if last is None:
            raise ArchiveError(_CORRUPT.format(name=latest.name))
        if not is_restart(last):
            if len(lines) >= 2:
                pred_raw, pred_name = lines[-2], latest.name
            else:
                pred_raw, pred_file = _previous_last_row(self.dir, latest)
                pred_name = pred_file.name if pred_file else latest.name
            if pred_raw is None:
                ok = last["seq"] == 0 and last["prev"] == ZERO_HASH
            else:
                pred = _parse_row(pred_raw)
                if pred is None:
                    raise ArchiveError(_CORRUPT.format(name=pred_name))
                ok = last["prev"] == pred["hash"] and last["seq"] == pred["seq"] + 1
            if not ok:
                raise ArchiveError(_CORRUPT.format(name=latest.name))
        self._tail = (last["seq"] + 1, last["hash"])
        return bool(partial)

    def _truncate_partial_anchor(self) -> bool:
        """anchors.jsonl 最後一行沒寫完（寫錨點時被中斷）就截掉，免得之後每次完整性檢查都報格式壞掉。
        截掉的只是簽章，資料本身在鏈上，下次寫入會再簽。回傳是否截掉了。"""
        path = self.dir / ANCHOR_FILE
        if not path.is_file():
            return False
        _, partial = _read_tail(path, 1)
        if not partial:
            return False
        _cut_tail(path, partial)
        print(f"簽章檔 {ANCHOR_FILE} 最後一行沒寫完（上次寫簽章時中斷），已截掉那一行並在封存裡記下標記；"
              "資料本身沒有少，下次寫入時會重新簽章。", flush=True)
        return True

    def _last_anchor(self) -> tuple[int, datetime]:
        """上一個錨點的 seq 與時間；沒有或讀不懂（包含時間沒寫時區）時當作從現在開始算
        （錨點檔的問題交給完整性檢查）。"""
        path = self.dir / ANCHOR_FILE
        try:
            lines, _ = _read_tail(path, 1) if path.exists() else ([], 0)
            a = json.loads(lines[-1].decode("utf-8")) if lines else None
            if (isinstance(a, dict) and isinstance(a.get("seq"), int) and not isinstance(a["seq"], bool)
                    and isinstance(a.get("time"), str)):
                t = datetime.fromisoformat(a["time"])
                if t.utcoffset() is not None:
                    return a["seq"], t
        except (OSError, UnicodeDecodeError, ValueError, RecursionError, OverflowError):
            pass
        return -1, self._clock()

    def _day(self) -> str:
        return self._clock().strftime('%Y-%m-%d')

    def _window(self, day: str) -> list[str]:
        """要記住編號的日期：day 與之前共 DEDUPE_DAYS 天（舊到新）。"""
        d = datetime.strptime(day, "%Y-%m-%d").date()
        return [(d - timedelta(days=i)).isoformat() for i in reversed(range(DEDUPE_DAYS))]

    def _load_seen(self) -> None:
        """從範圍內的日期檔讀回編號與種類；讀不懂的行略過（鏈的問題交給完整性檢查）。"""
        for day in self._window(self._day()):
            path = self.dir / f"{day}.jsonl"
            if not path.is_file():
                continue
            kinds = self._seen.setdefault(day, {})
            with open(path, "rb") as f:
                for line in f:
                    try:
                        row = json.loads(line.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError, RecursionError):
                        continue
                    if (isinstance(row, dict) and isinstance(row.get("id"), str)
                            and row.get("kind") in ("record", "error")):
                        _remember(kinds, row["id"], row["kind"])

    def _forget_old(self, day: str) -> None:
        keep = set(self._window(day))
        for d in [d for d in self._seen if d not in keep]:
            del self._seen[d]

    def remembered_days(self) -> list[str]:
        """記憶體裡還留著編號的日期（舊到新），給測試與除錯看。"""
        return sorted(self._seen)

    def _archived_kind(self, id_: str) -> str | None:
        """最近封存過的種類：有 record 就是 record，只有 error 是 error，沒封存過 None。"""
        found = None
        for kinds in self._seen.values():
            k = kinds.get(id_)
            if k == "record":
                return k
            found = found or k
        return found

    def _new_entries(self, entries: list[Entry]) -> list[Entry]:
        """去掉最近已封存過的（同一批前面的也算）：已有 record 的都跳過；只有 error 時，error 跳過、record 照寫。"""
        out, batch = [], {}
        for e in entries:
            if isinstance(e.id, str) and e.kind in ("record", "error"):  # 格式不對的交給 _build_rows 擋
                had = batch.get(e.id) or self._archived_kind(e.id)
                if had == "record" or (had == "error" and e.kind == "error"):
                    continue
                _remember(batch, e.id, e.kind)
            out.append(e)
        return out

    def _write_rows(self, rows: list[dict], day: str | None = None) -> None:
        """整批寫進 day（沒給就是當下日期）的檔並 fsync；成功才移動鏈尾。"""
        if self._broken:
            raise ArchiveError("封存檔上次寫到一半沒能復原，請重新啟動閘門讓它檢查封存檔")
        if not rows:
            return
        data = b"".join(_encode_row(r) for r in rows)
        try:
            _append_bytes(self.dir / f"{day or self._day()}.jsonl", data)
        except _Dirty:
            self._broken = True
            raise ArchiveError("寫入封存失敗，而且沒能把寫一半的資料清掉；請重新啟動閘門讓它檢查封存檔") from None
        except OSError:
            raise ArchiveError("寫入封存失敗（磁碟可能滿了或沒有權限），這一批沒有封存") from None
        self._tail = (rows[-1]["seq"] + 1, rows[-1]["hash"])

    def _build_rows(self, entries: list[Entry]) -> list[dict]:
        seq, prev = self._tail
        rows = []
        for e in entries:
            if e.kind not in ("record", "error") or not isinstance(e.id, str):
                raise ArchiveError("封存項目格式不對（種類只能是 record 或 error，編號要是文字）")
            plain = json.dumps(e.content, ensure_ascii=False, sort_keys=True).encode("utf-8")
            nonce = os.urandom(12)
            ct = self._aes.encrypt(nonce, plain, aad(e.id, seq))
            row = {"v": VERSION, "seq": seq, "kind": e.kind, "id": e.id,
                   "date": None if e.date is None else float(e.date),
                   "nonce": base64.b64encode(nonce).decode("ascii"),
                   "ct": base64.b64encode(ct).decode("ascii"), "text": None, "prev": prev}
            row["hash"] = line_hash(row)
            rows.append(row)
            seq, prev = seq + 1, row["hash"]
        return rows

    def _maybe_anchor(self) -> list[Anchor]:
        next_seq, last_hash = self._tail
        last_seq = next_seq - 1
        pending = last_seq - self._anchor_seq
        if pending <= 0:
            return []
        now = self._clock()
        if pending < self._every and (now - self._anchor_time).total_seconds() < self._seconds:
            return []
        sig = self._signing.sign(anchor_message(last_seq, last_hash))
        anchor = Anchor(seq=last_seq, hash=last_hash, time=now.isoformat(timespec="seconds"),
                        sig=base64.b64encode(sig).decode("ascii"))
        path = self.dir / ANCHOR_FILE
        data = json.dumps(anchor.to_json(), ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        try:
            if path.exists() and path.stat().st_size > 0:
                with open(path, "rb") as f:
                    f.seek(-1, os.SEEK_END)
                    if f.read(1) != b"\n":  # 上一行沒寫完時別黏在一起
                        data = b"\n" + data
            _append_bytes(path, data)
        except (OSError, _Dirty):
            print("簽章錨點寫不進封存目錄，資料本身已封存；下次寫入時會再試。", flush=True)
            return []
        self._anchor_seq, self._anchor_time = last_seq, now
        return [anchor]

    def append(self, entries: list[Entry]) -> list[Anchor]:
        """整批加密寫入並 fsync 才回傳；回傳這次新簽的錨點（可能空）。失敗丟 ArchiveError，鏈尾不前進。
        最近已封存過的編號（與同一批裡重複的編號）跳過：不產生列、不佔 seq。"""
        with self._lock:
            day = self._day()
            self._forget_old(day)
            rows = self._build_rows(self._new_entries(entries))
            self._write_rows(rows, day)
            kinds = self._seen.setdefault(day, {})
            for r in rows:  # fsync 成功才記住
                _remember(kinds, r["id"], r["kind"])
            return self._maybe_anchor()


def restart_chain(dir: str | Path, keys: ArchiveKeys, reason: str, *,
                  clock: Callable[[], datetime] = _local_now) -> None:
    """在鏈尾寫一行「從這裡開新鏈」的 note，不檢查前面是否完整（之後的完整性檢查會列出這個斷點）。
    prev 填上一行記載的 hash（讀不懂就往前找能讀懂的那一行），seq 接著那一行。"""
    directory = Path(dir)
    directory.mkdir(parents=True, exist_ok=True)
    seq, prev = 0, ZERO_HASH
    for path in _day_files(directory):
        raw = path.read_bytes()
        cut = raw.rfind(b"\n") + 1
        if cut < len(raw):
            _truncate_partial(path, len(raw) - cut)
        found = False
        for line in reversed(raw[:cut].split(b"\n")[:-1]):
            try:
                row = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                continue
            if (isinstance(row, dict) and isinstance(row.get("seq"), int) and not isinstance(row["seq"], bool)
                    and isinstance(row.get("hash"), str) and _HEX64.match(row["hash"])):
                seq, prev, found = row["seq"] + 1, row["hash"], True
                break
        if found:
            break
    note = _note_row(seq, prev, f"{RESTART_PREFIX} {reason}")
    path = directory / f"{clock().strftime('%Y-%m-%d')}.jsonl"
    try:
        _append_bytes(path, _encode_row(note))
    except (OSError, _Dirty):
        raise ArchiveError("開新鏈的標記寫不進封存目錄（磁碟可能滿了或沒有權限）") from None
