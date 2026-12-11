import json
from datetime import datetime

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from log_dlp import cli
from log_dlp.archive import ArchiveWriter, Entry
from log_dlp.archive.keys import ArchiveKeys

AES_HEX = "1a" * 32
SEED_HEX = "2b" * 32


def setup(tmp_path, monkeypatch):
    archive = tmp_path / "archive"
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"output:\n  archive:\n    dir: '{archive.as_posix()}'\n", encoding="utf-8")
    keys = ArchiveKeys(aes=bytes.fromhex(AES_HEX),
                       signing=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(SEED_HEX)))
    ArchiveWriter(archive, keys, clock=lambda: datetime.now().astimezone()).append(
        [Entry("a1", "record", {"log": "x"}, 1.0)])
    return archive, cfg


def last_row(archive):
    files = sorted(archive.glob("????-??-??.jsonl"))
    return json.loads(files[-1].read_text("utf-8").splitlines()[-1])


def test_cli_restart_chain(tmp_path, monkeypatch, capsys):
    archive, cfg = setup(tmp_path, monkeypatch)
    monkeypatch.setenv("ARCHIVE_KEY", AES_HEX)
    monkeypatch.setenv("ARCHIVE_SIGNING_KEY", SEED_HEX)
    assert cli.main(["archive", "restart-chain", "--reason", "硬碟壞過", "--config", str(cfg)]) == 0
    row = last_row(archive)
    assert row["kind"] == "note" and row["text"].startswith("restart-chain:") and "硬碟壞過" in row["text"]
    out = capsys.readouterr()
    assert "開新鏈" in out.out
    for secret in (AES_HEX, SEED_HEX):
        assert secret not in out.out and secret not in out.err


def test_cli_restart_chain_uses_dlp_config_env(tmp_path, monkeypatch):
    archive, cfg = setup(tmp_path, monkeypatch)
    monkeypatch.setenv("DLP_CONFIG", str(cfg))
    monkeypatch.setenv("ARCHIVE_KEY", AES_HEX)
    monkeypatch.setenv("ARCHIVE_SIGNING_KEY", SEED_HEX)
    assert cli.main(["archive", "restart-chain", "--reason", "測試用的原因"]) == 0
    assert last_row(archive)["kind"] == "note"


def test_cli_restart_chain_missing_key_returns_2(tmp_path, monkeypatch, capsys):
    archive, cfg = setup(tmp_path, monkeypatch)
    monkeypatch.setenv("ARCHIVE_KEY", "zz")
    assert cli.main(["archive", "restart-chain", "--reason", "硬碟壞過", "--config", str(cfg)]) == 2
    assert "ARCHIVE_KEY" in capsys.readouterr().err
    assert last_row(archive)["kind"] == "record"


def test_cli_restart_chain_archive_error_returns_2(tmp_path, monkeypatch, capsys):
    archive, cfg = setup(tmp_path, monkeypatch)
    monkeypatch.setenv("ARCHIVE_KEY", AES_HEX)
    monkeypatch.setenv("ARCHIVE_SIGNING_KEY", SEED_HEX)

    def boom(*a, **k):
        from log_dlp.archive import ArchiveError
        raise ArchiveError("開新鏈的標記寫不進封存目錄")
    monkeypatch.setattr("log_dlp.archive.writer.restart_chain", boom)
    assert cli.main(["archive", "restart-chain", "--reason", "硬碟壞過", "--config", str(cfg)]) == 2
    assert "寫不進" in capsys.readouterr().err
