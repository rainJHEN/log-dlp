import importlib.metadata
import subprocess
import sys

import log_dlp
from log_dlp import cli


def test_version_from_metadata():
    assert log_dlp.__version__ == importlib.metadata.version("log-dlp") == "0.10.0"


def test_base_import_loads_no_server_deps():
    code = "import log_dlp, sys; print([m for m in ('fastapi','uvicorn','elasticsearch') if m in sys.modules])"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert out.strip() == "[]"


def test_cli_version(capsys):
    assert cli.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == "log-dlp 0.10.0"
