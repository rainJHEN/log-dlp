import re
from array import array
from bisect import bisect_left

# 鍵（可帶引號）後接 : 或 =；鍵前不得是字元，避免從詞中間起算。
# 引號前可有反斜線（字串值裡跳脫過的 JSON，如 payload="{\"cvv\": ...}"），前後層數相同；
# 跳脫過的換行、Tab（字面上的 \n \r \t）也算鍵前的分隔。
# 反斜線串只從串的開頭吃（串中間的位置直接不成立），避免長串反斜線造成平方級回溯；
# 單一反斜線後直接接字母時照舊可當鍵的起點（C:\token=…）
# 鍵名可含 -（x-api-key），不以 - 結尾；- 後也可當鍵的起點，段數設上限，長串 a-a-a-… 才不會變平方級
# （超過上限的鍵名從後面的段起算，最後幾段照樣比得到）
# 鍵名以任何文字（含中文、全形英文、底線）開頭，不以數字開頭（12:30 不是鍵）；中文沒有分隔，用戶密碼 整個是一個鍵名。
# 分隔也認全形的 ：＝（中文 log 常見）
_KEY = re.compile(r"(?:(?<![\w.\\])|(?<=\\[nrt])|(?<=\\)(?=[^\W\d]))"
                  r"(?P<bs>\\*)(?P<q>[\"']?)(?P<key>[^\W\d]\w*(?:-+\w+){0,9})(?P=bs)(?P=q)\s*[:=：＝]\s*")
# 字面上的 \r \n（前面的反斜線為奇數個）緊接下一個欄位名稱：沒加引號的值在這裡結束
# （9-14：x-api-key: k\r\nAuthorization: … 不再把後面的 header 名稱包進遮罩）。
# 後面不是欄位名稱的 \n 照舊算值的一部分（偏向多遮）。
# 整串 \r\n\r\n 一次比對（finditer 不重疊），反斜線串只從開頭起算，維持線性
_ESCAPED_NL = re.compile(r"(?<!\\)(?:\\\\)*(?P<nl>(?:\\[rn])+)")
_KEY_AHEAD = re.compile(r"[\"']?[^\W\d]\w*(?:-+\w+){0,9}[\"']?\s*[:=：＝]")
_ESCAPED_QUOTE = re.compile(r"(\\+)(\")")  # 只認 \"：\' 多半是撇號（JSON 不跳脫單引號）
_ESCAPE_LETTER = re.compile(r"\\[nrt]")
_BARE_END = re.compile(r"[\s,;&})]")
_ESCAPE = re.compile(r"\\(.)", re.S)
_WHITESPACE = {"n": " \n", "r": " \r", "t": " \t"}
# 空引號值（password=""hunter2）後緊接的字元不是這些分隔（空白、標點、結尾括號、外層的引號）時，後面那段文字當成值
_GLUE_STOP = re.compile(r"[\s,;&})\]\"']|\\+[\"']")


def escape_view(text: str) -> str:
    """等長的檢視文字：跳脫過的換行、Tab（字面上的 \\n \\r \\t）換成空白加真正的控制字元。

    JSON 字串、repr 裡的跳脫換行在號碼比對、句子提示與白名單終點都應視為換行；
    跳脫過的反斜線（\\\\）成對略過，其後的 n 不算跳脫。
    """
    if "\\" not in text:
        return text
    return _ESCAPE.sub(lambda m: _WHITESPACE.get(m.group(1), m.group()), text)


Field = tuple[str, int, int, int, int, bool, bool, bool]


def newline_cuts(text: str, start: int = 0, end: int | None = None) -> list[int]:
    """text[start:end] 裡「字面 \\r \\n 緊接下一個欄位名稱」的位置（跳脫換行的反斜線處），依序排列。"""
    if "\\" not in text:
        return []
    end = len(text) if end is None else end
    return [m.start("nl") for m in _ESCAPED_NL.finditer(text, start, end) if _KEY_AHEAD.match(text, m.end())]


def find_values(text: str, view: str | None = None) -> list[Field]:
    """回傳 (小寫鍵名, 值起點, 值終點, 白名單終點, 鍵起點, 值有結尾, 鍵名確定, 無引號值)；值不含外圍引號，空值略過。

    無引號值：值沒有外圍引號（含空引號後緊接的那段文字，password=""hunter2）；呼叫端以此判斷，
    不要用值前一個字是不是引號來猜（空引號後緊接的值，前一個字正是結尾引號）。

    值終點遇到未結尾的引號或括號會 fail-closed 延伸；白名單終點只在有結尾時採用引號或括號範圍，
    否則用未加引號值的保守終點，避免白名單吃掉後面的內容。
    值內仍繼續掃描巢狀鍵；巢狀鍵的兩種終點都不超過外層值的終點。
    view 為 escape_view(text)：白名單終點在跳脫換行處就停；值終點照原文（偏向多遮），
    只有跳脫換行後緊接下一個欄位名稱時才在那裡結束（newline_cuts）。
    鍵名不確定（跳脫換行後拆出的鍵名、跨出無引號值的鍵）的欄位只該用來加遮，不該用來放行。
    """
    if view is None:
        view = escape_view(text)
    out: list[Field] = []
    delims = [m.start() for m in _BARE_END.finditer(text)]
    short = delims if view is text else [m.start() for m in _BARE_END.finditer(view)]
    memo: dict[int, tuple[int, bool]] = {}
    enclosing: list[tuple[int, bool]] = []  # 外層 (值終點, 是否無引號值)，終點由外而內遞減
    quotes: _EscapedQuotes | None = None  # 第一次遇到跳脫引號值時才建

    def bare_end(start: int, ends: list[int] = delims) -> int:
        i = bisect_left(ends, start)
        return ends[i] if i < len(ends) else len(text)

    cuts = newline_cuts(text)

    def bare_value_end(start: int) -> int:
        """無引號值的終點：下一個分隔字元，或字面 \\r\\n 緊接下一個欄位名稱處（取較近者）。"""
        end = bare_end(start)
        i = bisect_left(cuts, start + 1)
        return min(end, cuts[i]) if i < len(cuts) else end

    pos = 0
    while (m := _KEY.search(text, pos)) is not None:
        while enclosing and enclosing[-1][0] <= m.start():
            enclosing.pop()
        # 無引號值沒有結構：鍵跨出其終點時不受其限制（msg=password: x），取得的值與外層值不相交；
        # 這種鍵可能只是值的一部分，鍵名不確定
        # 鍵前是 \n 這類字面跳脫時，前面的反斜線須為奇數個才是跳脫換行（\\n 是跳脫的反斜線加 n）
        certain = not (m.start() >= 2 and text[m.start() - 1] in "nrt" and text[m.start() - 2] == "\\"
                       and not _escape_letter_before(text, m.start() - 1))
        while enclosing and enclosing[-1][1] and m.end() >= enclosing[-1][0]:
            enclosing.pop()
            certain = False
        limit = enclosing[-1][0] if enclosing else len(text)
        start = m.end()
        pos = start
        if start >= limit:  # 鍵跨出外層值（或已到文字結尾）
            if not enclosing:
                break
            pos = limit
            continue
        head = text[start]
        if head in "bB" and text[start + 1:start + 2] in ("\"", "'"):  # bytes 表示法 b'...'
            start += 1
            head = text[start]
        bare = False
        level = -1  # 引號值的跳脫層數（0 為一般引號）；非引號值為 -1
        escaped = _ESCAPED_QUOTE.match(text, start)
        if escaped is not None:
            level = len(escaped.group(1))
            start = escaped.end()
            if quotes is None:
                quotes = _EscapedQuotes(text)
            end, closed = quotes.closing(start, level)
            pos = start
        elif head in "\"'":
            level = 0
            start += 1
            end, closed = _closing_quote(text, start, head)
            pos = start  # 值內可能還有巢狀鍵，從值內容起點繼續掃描
        elif head in "{[":
            end, closed = _closing_bracket(text, start, memo)
            pos = start + 1
        else:
            end, closed, bare = bare_value_end(start), False, True  # 無引號值：白名單終點另以檢視文字計算
        glued = False
        if closed and end == start and level >= 0:
            # 空引號值後緊接文字（password=""hunter2、跳脫的 \"\"hunter2）：那段文字照無引號值的終點當成值。
            # 引號到底在哪裡結束不確定，只用來加遮（不進白名單、不採用「不是個資」）
            after = end + level + 1
            if after < limit and _GLUE_STOP.match(view, after) is None:
                start, end, closed, bare, glued = after, bare_value_end(after), False, True, True
                pos = start
        if end > limit:
            end, closed = limit, False
        if end > start:
            key, key_start = m.group("key").lower(), m.start("key")
            allow_end = end if closed else min(bare_end(start, short), end)
            # \npassword 可能是跳脫過的換行加 password，也可能是路徑；\rid 可能是 \r 加 id，也可能是 rid。
            # 兩個鍵名都列出，都標為不確定（只加遮），偏向多遮
            split = _escape_letter_before(text, key_start)
            out.append((key, start, end, allow_end, key_start, closed, certain and not split and not glued, bare))
            if split and len(key) > 1 and not key[1].isdigit() and key[1] != "-":
                out.append((key[1:], start, end, allow_end, key_start + 1, closed, False, bare))
            # x-member_no：舊版從最後一個 - 後起算鍵名（member_no），照舊列出讓自訂欄位、提示詞照樣加遮；
            # 標為不確定（只加遮），連字號鍵名不進白名單
            dash = key.rfind("-")
            if dash >= 0 and not key[dash + 1].isdigit():
                out.append((key[dash + 1:], start, end, allow_end, key_start + dash + 1, closed, False, bare))
            enclosing.append((end, bare))
    return out


def _escape_letter_before(text: str, key_start: int) -> bool:
    """鍵的第一個字母與前面的反斜線構成跳脫換行／Tab：前面的反斜線須為奇數個（\\\\n 是跳脫的反斜線加 n）。"""
    if key_start == 0 or not _ESCAPE_LETTER.match(text, key_start - 1):
        return False
    j = key_start - 1
    while j > 0 and text[j - 1] == "\\":
        j -= 1
    return (key_start - j) % 2 == 1


def _closing_quote(text: str, start: int, quote: str) -> tuple[int, bool]:
    """找結尾引號（略過反斜線跳脫）；沒有結尾引號就到行尾。回傳 (終點, 是否有結尾)。"""
    i = start
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == quote or c == "\n":
            return i, c == quote
        i += 1
    return len(text), False


# 從反斜線串開頭起比對：不然長反斜線串裡每個位置都會往後掃到串尾，變成平方級
_QUOTE_RUN = re.compile(r'(?<!\\)(\\*)"')
_NEWLINE = re.compile("\n")


class _EscapedQuotes:
    """全文的 " 與其前面的反斜線數，一次算好；每個跳脫值的結尾以二分搜尋查，避免各層各自掃到行尾。
    以 array 存放，記憶體與引號數成正比（引號很多的長行不會吃掉大量記憶體）。"""

    def __init__(self, text: str):
        self.len = len(text)
        self.pos = array("q")
        self.by_level: dict[int, array] = {}  # 反斜線數 → 該層引號在 pos 中的索引
        cnt = array("q")
        for m in _QUOTE_RUN.finditer(text):
            level = len(m.group(1))
            self.by_level.setdefault(level, array("q")).append(len(self.pos))
            self.pos.append(m.end() - 1)
            cnt.append(level)
        self.newlines = array("q", (m.start() for m in _NEWLINE.finditer(text)))
        # 每個引號往前最近、反斜線較少的引號索引（沒有為 -1）：判斷途中有沒有層數較少的引號
        self.lower = array("q", bytes(8 * len(cnt)))
        stack = array("q")
        for i, c in enumerate(cnt):
            while stack and cnt[stack[-1]] >= c:
                stack.pop()
            self.lower[i] = stack[-1] if stack else -1
            stack.append(i)

    def closing(self, start: int, level: int) -> tuple[int, bool]:
        """跳脫 level 層的引號值：結尾是前面恰有 level 個反斜線的引號（更多反斜線是更內層的內容）；
        沒有結尾就到行尾。途中遇到反斜線較少的引號表示外層字串已結束：終點照找（偏向多遮），
        但視為沒有結尾，白名單只用保守終點。回傳 (終點（不含結尾的反斜線）, 是否有結尾)。"""
        n = bisect_left(self.newlines, start)
        line_end = self.newlines[n] if n < len(self.newlines) else self.len
        lo = bisect_left(self.pos, start)
        same = self.by_level.get(level, [])
        k = bisect_left(same, lo)
        if k == len(same) or self.pos[same[k]] >= line_end:
            return line_end, False
        hi = same[k]
        broken = self.lower[hi] >= lo
        return self.pos[hi] - level, not broken


def _closing_bracket(text: str, start: int, memo: dict[int, tuple[int, bool]]) -> tuple[int, bool]:
    """從 { 或 [ 起算，引號感知的括號配對；不平衡就到文字結尾。回傳 (值終點（含結尾括號）, 是否有結尾)。

    掃描途中（引號外）遇到的每個左括號都記下配對結果；之後從同一個左括號起算的結果必然相同，
    直接查表或整段跳過，讓巢狀鍵的重複掃描維持線性。
    """
    if start in memo:
        return memo[start]
    stack: list[int] = []
    quote, i = None, start
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c in "{[":
            hit = memo.get(i)
            if hit is not None:
                if not hit[1]:
                    break
                i = hit[0]
                continue
            stack.append(i)
        elif c in "}]":
            memo[stack.pop()] = (i + 1, True)
            if not stack:
                return memo[start]
        i += 1
    for o in stack:
        memo[o] = (len(text), False)
    return len(text), False
