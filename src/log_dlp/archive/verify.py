"""封存完整性檢查：只看密文那一行的雜湊鏈與簽章錨點，不解密，所以不需要封存金鑰。

- 鏈從最早的日期檔驗起（start／end 只限制回報範圍），檢查每行 hash、prev、seq 連續、
  日期檔之間接得上（中間整個檔被刪會抓到）。
- 開新鏈（restart-chain）的 note 當作斷點放在 breaks，從那一行接著驗；斷點前的問題照樣回報。
- 錨點：簽章要對、指向的 seq 要存在且 hash 相符；最後一個有效錨點之後的筆數是 unanchored。
- 有給 ES 的錨點或 ES 裡的封存編號時，順便比對「ES 有、本機沒有」，抓得到被刪掉的尾端。
"""
import base64
import binascii
import json
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .writer import ANCHOR_FILE, DAY_FILE_RE, RESTART_PREFIX, VERSION, ZERO_HASH, anchor_message, is_restart, line_hash

ES = "ES"
EXAMPLES = 10


@dataclass
class Problem:
    file: str
    line: int
    message: str
    # 哪一道檢查抓到的：chain（逐筆重算指紋）、signature（驗證簽章）、es（跟 Elasticsearch 對照）
    check: str = field(init=False)

    def __post_init__(self):
        self.check = "es" if self.file == ES else "signature" if self.file == ANCHOR_FILE else "chain"


@dataclass
class VerifyReport:
    ok: bool
    count: int
    first_time: str | None
    last_time: str | None
    unanchored: int
    problems: list[Problem]
    breaks: list[Problem]
    es_checked: bool
    anchors: int = 0                     # 驗過、有效的簽章（錨點）個數
    es_anchor_count: int | None = None   # 拿來對照的 ES 簽章個數；沒對照是 None
    es_id_count: int | None = None       # 拿來對照的 ES log 編號個數；沒逐筆對照是 None


def _is_hex64(v) -> bool:
    if not isinstance(v, str) or len(v) != 64:
        return False
    try:
        bytes.fromhex(v)
    except ValueError:
        return False
    return v == v.lower()


def _is_seq(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def _load_row(raw: bytes) -> dict | None:
    """一行鏈紀錄；格式不對（不是 JSON、版本不對、seq／prev／hash 欄位不對）回 None。"""
    try:
        row = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(row, dict) or row.get("v") != VERSION or not _is_seq(row.get("seq")):
        return None
    if not (_is_hex64(row.get("prev")) and _is_hex64(row.get("hash"))):
        return None
    return row


def _seq_range(a: int, b: int) -> str:
    return f"seq {a}" if a == b else f"seq {a}～{b}"


def _file_date(name: str) -> date:
    return date.fromisoformat(name[:10])


def _missing_dates(before: str | None, current: str) -> str:
    """缺號出現在某個日期檔第 1 行時，說明可能是哪幾天的檔被刪掉。"""
    if before is None:
        return "比這個檔更早的日期檔可能被刪掉"
    d, end, days = _file_date(before) + timedelta(days=1), _file_date(current), []
    while d < end:
        days.append(d.isoformat())
        d += timedelta(days=1)
    if not days:
        return f"前一個日期檔 {before} 的尾端可能被刪掉"
    shown = "、".join(days[:5]) + (f" 等 {len(days)} 天" if len(days) > 5 else "")
    return f"{shown} 的日期檔可能被刪掉（或 {before} 的尾端被刪掉）"


def _local_iso(ts: float) -> str | None:
    """log 的 date 轉成本機時間；換不了本機時區（Windows 對很早的時間）就用 UTC，數字本身不合理回 None。"""
    try:
        utc = datetime.fromtimestamp(ts, timezone.utc)
    except (OSError, OverflowError, ValueError):
        return None
    try:
        return utc.astimezone().isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return utc.isoformat(timespec="seconds")


def _split_lines(path: Path) -> tuple[list[bytes], bytes]:
    parts = path.read_bytes().split(b"\n")
    return parts[:-1], parts[-1]


def verify(dir: str | Path, public_key: Ed25519PublicKey, *, start: date | None = None, end: date | None = None,
           es_anchors: list[dict] | None = None, es_ids: set[str] | None = None) -> VerifyReport:
    directory = Path(dir)
    problems: list[Problem] = []
    breaks: list[Problem] = []

    def in_range(name: str) -> bool:
        d = _file_date(name)
        return (start is None or d >= start) and (end is None or d <= end)

    files = []
    if directory.is_dir():
        files = sorted((p for p in directory.iterdir() if p.is_file() and DAY_FILE_RE.match(p.name)),
                       key=lambda p: p.name)

    seq_hashes: dict[int, set[str]] = {}  # hash 正確的行：seq → hash（重複 seq 可能有多個）
    seq_file: dict[int, str] = {}
    archive_ids: set[str] = set()
    count, dates = 0, []
    exp_seq, exp_prev, known = 0, ZERO_HASH, True
    before: str | None = None

    for path in files:
        name, report = path.name, in_range(path.name)

        def add(target: list[Problem], line: int, message: str) -> None:
            if report:
                target.append(Problem(name, line, f"{name} 第 {line} 行：{message}"))

        rows, partial = _split_lines(path)
        for n, raw in enumerate(rows, 1):
            row = _load_row(raw)
            if row is None:
                add(problems, n, "讀不懂（格式壞掉），可能被改過或損壞")
                known = False
                continue
            seq = row["seq"]
            if row.get("kind") in ("record", "error") and isinstance(row.get("id"), str):
                archive_ids.add(row["id"])
            if line_hash(row) != row["hash"]:
                add(problems, n, "內容被改過（雜湊不符）")
            else:
                if is_restart(row):
                    reason = row["text"][len(RESTART_PREFIX):].strip()
                    add(breaks, n, f"從這裡開新鏈，原因：{reason}")
                elif known and seq > exp_seq:
                    where = f"第 {n - 1} 行之後的紀錄不見了" if n > 1 else _missing_dates(before, name)
                    add(problems, n, f"前面少了 {_seq_range(exp_seq, seq - 1)}（{where}）")
                elif known and seq < exp_seq:
                    add(problems, n, f"順序不對（這裡應該是 seq {exp_seq}，卻是 seq {seq}），可能被搬動或重複")
                elif known and row["prev"] != exp_prev:
                    add(problems, n, "接不上前一行（prev 不符），可能前一行被換掉")
                seq_hashes.setdefault(seq, set()).add(row["hash"])
                seq_file.setdefault(seq, name)
                if report and row.get("kind") in ("record", "error"):
                    count += 1
                    if isinstance(row.get("date"), (int, float)) and not isinstance(row["date"], bool):
                        dates.append(float(row["date"]))
            exp_seq, exp_prev, known = seq + 1, row["hash"], True
        if partial:
            add(problems, len(rows) + 1, "最後一行沒寫完（沒有換行結尾），可能寫到一半中斷")
        before = name

    last_anchor, local_anchors = _check_anchors(directory, public_key, seq_hashes, seq_file, in_range, problems)
    unanchored = sum(1 for s in seq_hashes if s > last_anchor)

    if es_anchors is not None:
        _compare_es_anchors(es_anchors, local_anchors, last_anchor, problems)
    if es_ids is not None:
        missing = sorted(i for i in es_ids if i not in archive_ids)
        if missing:
            problems.append(Problem(ES, 0, f"ES 有 {len(missing)} 筆 log 在封存裡找不到（例如 "
                                           f"{'、'.join(missing[:EXAMPLES])}），可能封存尾端被刪掉"))

    return VerifyReport(ok=not problems, count=count,
                        first_time=_local_iso(min(dates)) if dates else None,
                        last_time=_local_iso(max(dates)) if dates else None,
                        unanchored=unanchored, problems=problems, breaks=breaks,
                        es_checked=es_anchors is not None or es_ids is not None,
                        anchors=len(local_anchors),
                        es_anchor_count=len(es_anchors) if es_anchors is not None else None,
                        es_id_count=len(es_ids) if es_ids is not None else None)


def _check_anchors(directory: Path, public_key: Ed25519PublicKey, seq_hashes: dict[int, set[str]],
                   seq_file: dict[int, str], in_range, problems: list[Problem]) -> tuple[int, dict[int, str]]:
    """驗 anchors.jsonl 每一行；回傳（最後一個有效錨點的 seq（沒有是 -1）, 有效錨點 seq → hash）。"""
    path = directory / ANCHOR_FILE
    valid: dict[int, str] = {}
    if not path.is_file():
        return -1, valid
    rows, partial = _split_lines(path)
    if partial:
        rows.append(partial)

    def add(n: int, seq: int | None, message: str) -> None:
        if seq is not None and seq in seq_file and not in_range(seq_file[seq]):
            return
        problems.append(Problem(ANCHOR_FILE, n, f"{ANCHOR_FILE} 第 {n} 行：{message}"))

    for n, raw in enumerate(rows, 1):
        if not raw.strip():
            continue
        try:
            a = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            a = None
        if not (isinstance(a, dict) and _is_seq(a.get("seq")) and _is_hex64(a.get("hash"))
                and isinstance(a.get("sig"), str)):
            add(n, None, "讀不懂（格式壞掉），可能被改過或損壞")
            continue
        seq, h = a["seq"], a["hash"]
        try:
            public_key.verify(base64.b64decode(a["sig"], validate=True), anchor_message(seq, h))
        except (InvalidSignature, binascii.Error, ValueError):
            add(n, seq, "簽章不對（不是用封存的簽章金鑰簽的），可能被偽造或改過")
            continue
        if seq not in seq_hashes:
            add(n, seq, f"簽章指向的 seq {seq} 在封存裡找不到，那段紀錄可能被刪掉")
        elif h not in seq_hashes[seq]:
            add(n, seq, f"簽章記的雜湊和封存裡 seq {seq} 那一行不符，那一行可能被換掉")
        else:
            valid[seq] = h
    return max(valid, default=-1), valid


def _compare_es_anchors(es_anchors: list[dict], local: dict[int, str], last_anchor: int,
                        problems: list[Problem]) -> None:
    missing, es_max = [], -1
    for a in es_anchors:
        seq = a.get("seq") if isinstance(a, dict) else None
        if not _is_seq(seq):
            continue
        es_max = max(es_max, seq)
        if local.get(seq) != a.get("hash"):
            missing.append(seq)
    if missing:
        shown = "、".join(str(s) for s in sorted(missing)[:EXAMPLES])
        problems.append(Problem(ES, 0, f"ES 有 {len(missing)} 個簽章在本機 {ANCHOR_FILE} 找不到或對不上"
                                       f"（例如 seq {shown}），本機的簽章或封存可能被刪掉或改過"))
    if es_max > last_anchor:
        local_text = f"seq {last_anchor}" if last_anchor >= 0 else "還沒有任何簽章"
        problems.append(Problem(ES, 0, f"本機最後一個有效簽章停在 {local_text}，ES 的簽章到 seq {es_max}："
                                       "封存尾端可能被刪掉"))
