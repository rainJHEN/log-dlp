import hashlib
import hmac
import re
import subprocess
import sys

import pytest

from log_dlp.pseudonym import fingerprint, normalize, pseudonym

PEPPER = "k" * 32


@pytest.mark.parametrize("type_, prefix, values", [
    ("phone", "PHONE_", ["0912-345-678", "0912345678", "+886912345678", "+886 912 345 678", "０９１２３４５６７８"]),
    ("tw_id", "ID_", ["A123456789", "a123456789", "Ａ１２３４５６７８９", " A123456789 "]),
    ("card_number", "CARD_", ["4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111"]),
])
def test_same_number_same_code(type_, prefix, values):
    codes = {pseudonym(PEPPER, type_, v, prefix) for v in values}
    assert len(codes) == 1


def test_email_dots_matter():
    assert pseudonym(PEPPER, "email", "a.b@x.com", "EMAIL_") != pseudonym(PEPPER, "email", "ab@x.com", "EMAIL_")
    assert pseudonym(PEPPER, "email", "A.B@X.com", "EMAIL_") == pseudonym(PEPPER, "email", "a.b@x.com", "EMAIL_")


def test_type_in_hash():
    tw = pseudonym(PEPPER, "tw_id", "A123456789", "ID_")
    arc = pseudonym(PEPPER, "arc_id", "A123456789", "ARC_")
    assert tw[len("ID_"):] != arc[len("ARC_"):]


def test_known_vector():
    expected = "ID_" + hmac.new(PEPPER.encode("utf-8"), b"tw_id:A123456789", hashlib.sha256).hexdigest()[:12]
    code = pseudonym(PEPPER, "tw_id", "A123456789", "ID_")
    assert code == expected
    assert len(code) == 3 + 12
    assert re.fullmatch(r"[0-9a-f]{12}", code[3:])


@pytest.mark.parametrize("type_, value, prefix, expected", [
    # 寫死的代號：正規化或公式一改，這些就會失敗（上線後改了等於所有代號都變）
    ("會員編號", "ａ１２３-456 789", "MEM_", "MEM_3225523b8435"),
    ("phone", "+886 0912 345 678", "PHONE_", "PHONE_cb307f0db2ef"),
    ("email", "A.B@X.com", "EMAIL_", "EMAIL_df24345df246"),
    ("tw_id", "A123456789", "ID_", "ID_2af73fea6057"),
    ("card_number", "4111 1111 1111 1111", "CARD_", "CARD_3d3dc75c4089"),
])
def test_frozen_vectors(type_, value, prefix, expected):
    assert pseudonym(PEPPER, type_, value, prefix) == expected


def test_lone_surrogate_does_not_raise():
    # JSON 的 "\ud800" 會變成單獨的代理字元；UTF-8 編不了，用 surrogatepass 照樣換算
    a = pseudonym(PEPPER, "會員編號", "M\ud800", "MEM_")
    assert a.startswith("MEM_") and a != pseudonym(PEPPER, "會員編號", "M\ud801", "MEM_")


def test_different_pepper_different_code():
    assert pseudonym(PEPPER, "tw_id", "A123456789", "ID_") != pseudonym("j" * 32, "tw_id", "A123456789", "ID_")


def test_fingerprint_stable_and_not_pepper():
    fp = fingerprint(PEPPER)
    assert fp == fingerprint(PEPPER)
    assert fp != fingerprint("j" * 32)
    assert PEPPER not in fp and len(fp) == 16
    assert fp == hmac.new(PEPPER.encode("utf-8"), b"log-dlp pepper fingerprint v1", hashlib.sha256).hexdigest()[:16]


def test_base_import_only_stdlib():
    code = ("import sys, log_dlp.pseudonym; "
            "print(sorted(m for m in sys.modules if m.split('.')[0] in ('fastapi', 'ruamel') "
            "or m.startswith('log_dlp.admin')))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert out.strip() == "[]"


@pytest.mark.parametrize("type_, a, b", [
    ("tw_id", "ß1", "SS1"),
    ("tw_id", "ı23", "I23"),
    ("email", "İ@x.com", "i̇@x.com"),
])
def test_case_folding_ascii_only(type_, a, b):
    assert pseudonym(PEPPER, type_, a, "X_") != pseudonym(PEPPER, type_, b, "X_")


def test_case_folding_keeps_non_ascii_letters():
    assert normalize("tw_id", "ß1") == "ß1"
    assert normalize("tw_id", "ı23") == "ı23"
    assert normalize("email", "İ@X.com") == "İ@x.com"


def test_unicode_dashes_removed():
    values = ["4111–1111–1111–1111", "4111-1111-1111-1111", "4111111111111111",
              "4111—1111−1111‐1111"]
    assert {normalize("card_number", v) for v in values} == {"4111111111111111"}


@pytest.mark.parametrize("value, expected", [
    ("+886 0912 345 678", "0912345678"),
    ("+886912345678", "0912345678"),
    ("0912345678", "0912345678"),
    ("+886 37 123456", "88637123456"),
])
def test_phone_country_code(value, expected):
    assert normalize("phone", value) == expected
