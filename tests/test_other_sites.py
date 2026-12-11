import pytest

from log_dlp import default_config, detect
from log_dlp.redact import redact


@pytest.mark.parametrize("line,secret", [
    ('127.0.0.1 - - [19/Oct/2026:08:00:00 +0800] "GET /api/users?email=wang%40example.com HTTP/1.1" 200 512', "wang%40example.com"),
    ('{"level":"info","msg":"signup","user":{"nationalId":"A123456789","mobile":"0912345678"}}', "A123456789"),
    ("[2026-10-19 08:00:00] production.ERROR: card 4111 1111 1111 1111 declined", "4111 1111 1111 1111"),
])
def test_other_site_formats(line, secret):
    out, _ = redact(line, detect(line, default_config(env={})))
    assert secret not in out
