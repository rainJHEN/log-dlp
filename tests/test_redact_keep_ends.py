import subprocess
import sys
from pathlib import Path

import pytest

from log_dlp.config import KeepEnds, parse_config
from log_dlp.detector import Finding, detect
from log_dlp.pipeline import process
from log_dlp.redact import SEVERITY, redact

F = lambda t, a, s, e, d="regex": Finding(t, d, s, e, a)  # noqa: E731

NHI_RULE = r"""custom:
  - name: 健保卡號
    pattern: '\d{4} \d{4} \d{4}'
    action: keep_ends
    front: 2
    back: 2
"""


@pytest.fixture
def nhi():
    return parse_config(NHI_RULE, env={})


def test_keep_ends_basic(nhi):
    text = "病患健保卡 0000 1234 5678"
    out, fs = redact(text, detect(text, nhi), nhi)
    assert out == "病患健保卡 00** **** **78"
    assert len(fs) == 1 and fs[0].action == "keep_ends" and out[fs[0].start:fs[0].end] == "00** **** **78"


def test_keep_ends_preserves_separators_and_char():
    cfg = parse_config("builtin:\n  phone: {action: keep_ends, front: 2, back: 3, char: '#'}\n", env={})
    assert cfg.keep_ends["phone"] == KeepEnds(2, 3, "#")
    text = "tel 0912-345-678"
    out, _ = redact(text, detect(text, cfg), cfg)
    assert out == "tel 09##-###-678"


def test_keep_ends_counts_every_alnum_char():
    cfg = parse_config("custom:\n  - {name: t, pattern: 'X.*', action: keep_ends, front: 1, back: 1}\n", env={})
    out, _ = redact("XA-１２中B9", [F("t", "keep_ends", 0, 8, "custom")], cfg)
    assert out == "X*-****9"


@pytest.mark.parametrize("yaml_text,text,expected", [
    (NHI_RULE, "健保卡 0000 1234 ５６７８", "健保卡 00** **** **７８"),
    (NHI_RULE, "健保卡 ０９００ １２３４ ５６７８", "健保卡 ０９** **** **７８"),
    ("builtin:\n  phone: {action: keep_ends, front: 2, back: 3}\n", "tel 0912-３４５-678", "tel 09**-***-678"),
])
def test_keep_ends_full_width_digits_are_masked(yaml_text, text, expected):
    cfg = parse_config(yaml_text, env={})
    out, fs = redact(text, detect(text, cfg), cfg)
    assert out == expected
    k = cfg.keep_ends[fs[0].type]
    assert sum(c.isalnum() for c in out[fs[0].start:fs[0].end]) == k.front + k.back


@pytest.mark.parametrize("action", ["mask_phone", "mask_email"])
def test_custom_phone_email_formats_downgrade_to_mask(action):
    cfg = parse_config(f"custom:\n  - {{name: emp, pattern: '[A-Z][0-9]{{6}}', action: {action}}}\n", env={})
    text = "員工 A123456"
    out, fs = redact(text, detect(text, cfg), cfg)
    assert out == "員工 [emp]" and fs[0].action == "mask"


def test_keep_ends_too_short_masks_all():
    cfg = parse_config("custom:\n  - {name: 病歷號, pattern: 'A[0-9]{7}', action: keep_ends, front: 4, back: 4}\n",
                       env={})
    out, fs = redact("A1234567", [F("病歷號", "keep_ends", 0, 8, "custom")], cfg)
    assert out == "[病歷號]" and fs[0].action == "mask"


def test_keep_ends_without_config_or_params_fails_closed(nhi):
    value = "0000 1234 5678"
    assert redact(value, [F("健保卡號", "keep_ends", 0, len(value), "custom")])[0] == "[健保卡號]"
    out, fs = redact(value, [F("其他", "keep_ends", 0, len(value), "custom")], nhi)
    assert out == "[其他]" and fs[0].action == "mask"


def test_custom_format_requires_fullmatch(nhi):
    wide = "0000 1234 5678 9"
    out, fs = redact(wide, [F("健保卡號", "keep_ends", 0, len(wide), "custom")], nhi)
    assert out == "[健保卡號]" and fs[0].action == "mask"
    # 兩個同類型 finding 合併成較寬的範圍，也不保留格式
    text = "0000 1234 5678 9012"
    out, _ = redact(text, [F("健保卡號", "keep_ends", 0, 14, "custom"), F("健保卡號", "keep_ends", 5, 19, "custom")],
                    nhi)
    assert out == "[健保卡號]"


def test_custom_keep_last4_now_formats():
    cfg = parse_config("custom:\n  - {name: member_no, pattern: 'M[0-9]{8}', action: keep_last4}\n", env={})
    text = "會員 M12345678"
    out, _ = redact(text, detect(text, cfg), cfg)
    assert out == "會員 M****5678"
    # 沒有 config 時維持 v0.3.1 的已知限制
    assert redact("M12345678", [F("member_no", "keep_last4", 0, 9, "custom")])[0] == "[member_no]"


def test_custom_field_rule_without_pattern_still_masks():
    cfg = parse_config("custom:\n  - {name: member_no, field: member, action: keep_last4}\n", env={})
    out, _ = redact("M12345678", [F("member_no", "keep_last4", 0, 9, "custom")], cfg)
    assert out == "[member_no]"


def test_keep_ends_card_not_one_card_is_masked():
    cfg = parse_config("builtin:\n  card_number: {action: keep_ends, front: 4, back: 4}\n", env={})
    text = "卡號 4111111111111111123"  # 卡號直接接 CVV：整串不是一張卡號
    out, _ = redact(text, detect(text, cfg), cfg)
    assert "123" not in out and "4111" not in out


def test_keep_ends_severity():
    assert SEVERITY["keep_ends"] == 2


def test_no_config_is_v031():
    path = Path(__file__).with_name("test_redact.py")
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(path)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-2000:]


def test_pipeline_uses_keep_ends(nhi):
    out = process({"log": "健保卡 0000 1234 5678"}, nhi).redacted_record
    assert out["log"] == "健保卡 00** **** **78"


def test_pipeline_redacts_keys_with_config(nhi):
    out = process({"0000 1234 5678": 1}, nhi).redacted_record
    assert "00** **** **78" in out


def test_server_scan_uses_keep_ends(tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from log_dlp.server import create_app
    from log_dlp.watcher import ConfigWatcher

    p = tmp_path / "c.yaml"
    p.write_text(NHI_RULE, encoding="utf-8")
    client = TestClient(create_app(ConfigWatcher(p, interval=0), sink=None))
    body = client.post("/scan", json={"text": "健保卡 0000 1234 5678"}).json()
    assert body["redacted"] == "健保卡 00** **** **78"
