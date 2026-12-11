import ast
from pathlib import Path

import log_dlp

FORBIDDEN = {"app", "main", "synth", "scripts", "processor"}


def test_package_imports_nothing_from_repo_side():
    for py in Path(log_dlp.__file__).parent.rglob("*.py"):
        tree = ast.parse(py.read_text(encoding="utf-8"))
        names = [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
        names += [n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level == 0]
        assert not [m for m in names if m.split(".")[0] in FORBIDDEN], py
