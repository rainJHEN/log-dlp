import pytest

from log_dlp.archive.keys import load_archive_keys, supervisor_token
from log_dlp.config import ConfigError, parse_config

GOOD = "ab" * 32


def test_load_keys_ok():
    k = load_archive_keys(parse_config(""), {"ARCHIVE_KEY": GOOD, "ARCHIVE_SIGNING_KEY": "cd" * 32})
    assert len(k.aes) == 32 and GOOD not in repr(k)


@pytest.mark.parametrize("bad", ["", "ab" * 31, "zz" * 32, "ab" * 33])
@pytest.mark.parametrize("name", ["ARCHIVE_KEY", "ARCHIVE_SIGNING_KEY"])
def test_load_keys_rejects(name, bad):
    env = {"ARCHIVE_KEY": GOOD, "ARCHIVE_SIGNING_KEY": GOOD, name: bad}
    with pytest.raises(ConfigError) as e:
        load_archive_keys(parse_config(""), env)
    assert name in str(e.value) and (not bad or bad not in str(e.value))


def test_supervisor_token():
    assert supervisor_token({}) is None
    assert supervisor_token({"DLP_SUPERVISOR_TOKEN": "x" * 23}) is None
    assert supervisor_token({"DLP_SUPERVISOR_TOKEN": "x" * 24}) == "x" * 24
