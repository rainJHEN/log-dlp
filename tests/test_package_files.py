"""log-dlp 單獨發佈到 GitHub 時要帶的檔案：授權、套件 metadata、README 的安裝說明、.gitignore。

PKG 是 dlp/（匯出到 log-dlp repo 後就是 repo 根目錄），兩邊都能跑。
"""
import re
import tomllib
from pathlib import Path

PKG = Path(__file__).resolve().parents[1]


def test_license_is_mit():
    text = (PKG / "LICENSE").read_text("utf-8")
    assert text.startswith("MIT License") and "Copyright (c) 2026 rainJHEN" in text


def test_pyproject_metadata():
    meta = tomllib.loads((PKG / "pyproject.toml").read_text("utf-8"))["project"]
    assert meta["license"] == "MIT" and meta["license-files"] == ["LICENSE"]
    assert meta["urls"]["Homepage"] == "https://github.com/rainJHEN/log-dlp"
    assert "authors" not in meta  # 不放信箱


def test_readme_install_lines():
    text = (PKG / "README.md").read_text("utf-8")
    v = tomllib.loads((PKG / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    assert f'pip install "git+https://github.com/rainJHEN/log-dlp@v{v}"' in text
    assert f'pip install "log-dlp[server] @ git+https://github.com/rainJHEN/log-dlp@v{v}"' in text
    assert set(re.findall(r"@v\d+\.\d+\.\d+", text)) == {f"@v{v}"}   # 升版後不能殘留舊版的安裝指令
    assert ".whl" not in text and "不上 PyPI" not in text and "log_dlp-0.7.1" not in text
    assert "](../" not in text  # 不連到 sec-scanner 才有的檔案
    assert not re.search(r'pip install "?log-dlp(\[server\])?"?\s*$', text, re.M)  # 依賴混淆


def test_gitignore_covers_secrets():
    lines = (PKG / ".gitignore").read_text("utf-8").split()
    assert {".env", "*.key", "*.pem", "dist/", "build/", "__pycache__/"} <= set(lines)
