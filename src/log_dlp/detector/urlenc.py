import re
from urllib.parse import unquote_plus

_SEGMENT = re.compile(r"""[^\s&=?"'`]+""")
_ESCAPE = re.compile(r"%[0-9A-Fa-f]{2}|[+]")


def encoded_segments(text: str) -> list[tuple[int, int, str]]:
    """含 %XX 或 + 的片段：(原始起點, 原始終點, unquote_plus 後的字串)。"""
    return [
        (m.start(), m.end(), unquote_plus(m.group()))
        for m in _SEGMENT.finditer(text)
        if _ESCAPE.search(m.group())
    ]
