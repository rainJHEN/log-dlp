"""全形折疊：號碼比對與句子提示用的半形檢視。只用標準函式庫，不 import detector 其他模組（context 也要用）。"""

# 全形英數與標點（U+FF01–U+FF5E）一對一換成半形、全形空白換成空白；長度不變，finding 範圍與原文相同。
# 全形反斜線（U+FF3C）不折，否則「＼ｎ」會被當成跳脫換行。
_FULLWIDTH = str.maketrans(
    {cp: cp - 0xFEE0 for cp in range(0xFF01, 0xFF5F) if cp != 0xFF3C} | {0x3000: " "}
)


def fold_fullwidth(text: str) -> str:
    """全形號碼的比對用檢視：等長換成半形，其他字元不動。"""
    return text.translate(_FULLWIDTH)
