import hashlib
from pathlib import Path

import pytest

from log_dlp.config import BUILTIN_DEFAULTS, ConfigError, default_config, load_config, parse_config
from log_dlp.detector.context import key_hint


def test_default_config_enables_all_builtin_types():
    cfg = default_config(env={})
    assert cfg.builtin == BUILTIN_DEFAULTS and cfg.custom == () and cfg.version == "default"
    assert cfg.message_key == "log" and cfg.allow_fields == {"rid", "trace_id"} and cfg.pepper is None


def test_parse_partial_config_keeps_defaults():
    cfg = parse_config("builtin:\n  phone: drop\n", env={})
    assert cfg.builtin["phone"] == "drop" and cfg.builtin["tw_id"] == "hmac"
    assert cfg.es_index == "logs-redacted" and cfg.es_username is None


def test_parse_custom_rules_pattern_and_field():
    cfg = parse_config("custom:\n  - {name: exam_ticket, pattern: 'EX\\d{8}', action: mask}\n"
                       "  - {name: member_no, field: Member_No, action: hmac}\n", env={})
    assert cfg.custom[0].pattern.search("EX12345678") and cfg.custom[0].field is None
    assert cfg.custom[1].field == "member_no" and cfg.custom[1].pattern is None


def test_version_is_content_hash():
    assert parse_config("version: 1\n", env={}).version == hashlib.sha256(b"version: 1\n").hexdigest()[:6]


def test_pepper_from_env_or_argument_and_hidden_from_repr():
    env_pepper, given = "s3cret-pepper-" + "e" * 18, "given-" + "g" * 26  # 都是 32 字元
    assert default_config(env={"DLP_PEPPER": env_pepper}).pepper == env_pepper
    cfg = default_config(pepper=given, env={"DLP_PEPPER": env_pepper})
    assert cfg.pepper == given and given not in repr(cfg)
    assert default_config(env={"DLP_PEPPER": ""}).pepper is None


def test_es_auth_fields():
    cfg = parse_config("output:\n  elasticsearch:\n    username: elastic\n    password_env: ELASTIC_PASSWORD\n"
                       "    ca_cert: /etc/dlp/ca.crt\n", env={})
    assert (cfg.es_username, cfg.es_password_env, cfg.es_ca_cert) == ("elastic", "ELASTIC_PASSWORD", "/etc/dlp/ca.crt")


@pytest.mark.parametrize("text", [
    "builtin: [oops",                                              # YAML 語法錯
    "builtin:\n  phone: shred\n",                                  # 未知 action
    "builtin:\n  passport: mask\n",                                # 未知內建類型
    "custom:\n  - {name: x, pattern: '(', action: mask}\n",        # 正規表示式無法編譯
    "custom:\n  - {name: x, pattern: 'a', field: b, action: mask}\n",  # pattern 與 field 同時出現
    "custom:\n  - {name: x, action: mask}\n",                      # 兩者都沒有
    "custom:\n  - {name: x, pattern: 'a', action: off}\n",         # off 只能用於 builtin
    "builtin:\n  phone: [a]\n",                                    # action 為清單（不可雜湊）
    "builtin:\n  phone: {a: b}\n",                                # action 為 mapping
    "custom:\n  - {name: x, pattern: a, action: [m]}\n",          # custom action 為清單
    "- just a list\n",                                             # 頂層不是 mapping
    "output:\n  elasticsearch:\n    username: elastic\n",          # 有帳號沒有 password_env
    "output:\n  elasticsearch:\n    username: e\n    password_env: P\n    api_key_env: K\n",  # 帳密與 API key 並存
])
def test_invalid_config_raises(text):
    with pytest.raises(ConfigError):
        parse_config(text, env={})


def test_empty_file_is_default_values():
    assert parse_config("", env={}).builtin == BUILTIN_DEFAULTS


PKG = Path(__file__).resolve().parents[1]           # dlp/（匯出到 log-dlp 後是 repo 根目錄）
REAL_CONFIG = PKG.parent / "config" / "dlp.yaml"     # sec-scanner 實際用的設定檔，log-dlp repo 沒有


@pytest.mark.parametrize("path", [
    PKG / "config.example.yaml",
    pytest.param(REAL_CONFIG, marks=pytest.mark.skipif(not REAL_CONFIG.exists(),
                                                       reason="只在 sec-scanner 裡跑：需要 config/dlp.yaml")),
])
def test_shipped_config_files_are_valid(path):
    cfg = load_config(path, env={})
    assert cfg.archive_key_env == "ARCHIVE_KEY" and cfg.pepper_env == "DLP_PEPPER"


def test_public_exports():
    from log_dlp import Config, ConfigError, default_config, load_config  # noqa: F401


@pytest.mark.parametrize("text,attr,expected", [
    ("input:\n  message_key:\n", "message_key", "log"),
    ("secrets:\n  pepper_env:\n", "pepper_env", "DLP_PEPPER"),
    ("secrets:\n  archive_key_env:\n", "archive_key_env", "ARCHIVE_KEY"),
    ("output:\n  elasticsearch:\n    url:\n", "es_url", "http://elasticsearch:9200"),
    ("output:\n  elasticsearch:\n    index:\n", "es_index", "logs-redacted"),
    ("output:\n  archive:\n    dir:\n", "archive_dir", "/data/archive"),
])
def test_null_required_string_falls_back_to_default(text, attr, expected):
    assert getattr(parse_config(text, env={}), attr) == expected


def test_null_pepper_env_still_reads_default_env():
    assert parse_config("secrets:\n  pepper_env:\n", env={"DLP_PEPPER": "p" * 32}).pepper == "p" * 32


@pytest.mark.parametrize("text,where", [
    ("input:\n  message_key: ''\n", "input.message_key"),
    ("output:\n  elasticsearch:\n    url: ''\n", "output.elasticsearch.url"),
    ('output:\n  elasticsearch:\n    index: ""\n', "output.elasticsearch.index"),
    ("secrets:\n  pepper_env: ''\n", "secrets.pepper_env"),
    ("secrets:\n  archive_key_env: ''\n", "secrets.archive_key_env"),
])
def test_empty_required_string_rejected(text, where):
    with pytest.raises(ConfigError, match=where.replace(".", r"\.")):
        parse_config(text, env={})


def test_null_optional_string_stays_none():
    cfg = parse_config("output:\n  elasticsearch:\n    username:\n    password_env:\n    ca_cert:\n", env={})
    assert cfg.es_username is None and cfg.es_password_env is None and cfg.es_ca_cert is None


@pytest.mark.parametrize("text", [
    "allowlist:\n  patterns: ['a{4294967296}']\n",            # re.compile 丟 OverflowError
    "[" * 5000,                                              # YAML 巢狀過深丟 RecursionError
], ids=["regex_overflow", "yaml_too_deep"])
def test_pathological_config_raises_config_error(text):
    with pytest.raises(ConfigError):
        parse_config(text, env={})


def test_checksum_default_on_and_ubn_report():
    cfg = default_config(env={})
    assert cfg.checksum is True and cfg.builtin["ubn"] == "report"


def test_checksum_off():
    assert parse_config("detection:\n  checksum: false\n", env={}).checksum is False


def test_checksum_null_is_default():
    assert parse_config("detection:\n  checksum:\n", env={}).checksum is True


@pytest.mark.parametrize("text", ["detection:\n  checksum: 'yes'\n", "detection:\n  checksum: 1\n",
                                  "detection: [1]\n"])
def test_checksum_must_be_bool(text):
    with pytest.raises(ConfigError):
        parse_config(text, env={})


def test_context_defaults():
    c = default_config(env={}).context
    assert c.enabled is True and c.window == 10 and key_hint("id_no", c) == ("sensitive", "tw_id")


def test_context_user_settings():
    c = parse_config("context:\n  window: 5\n  sensitive: {員工身分證: tw_id}\n  not_sensitive: [shipment_no]\n"
                     "  disable: [version]\n", env={}).context
    assert c.window == 5 and key_hint("version", c) is None and key_hint("shipment_no", c) == ("not_sensitive", None)
    assert key_hint("員工身分證", c) == ("sensitive", "tw_id")


def test_context_null_fields_are_default():
    c = parse_config("context:\n  enabled:\n  window:\n  sensitive:\n  not_sensitive:\n  disable:\n", env={}).context
    assert c == default_config(env={}).context


def test_context_disabled():
    c = parse_config("context:\n  enabled: false\n", env={}).context
    assert c.enabled is False and key_hint("id_no", c) is None


@pytest.mark.parametrize("text", ["context:\n  enabled: 'yes'\n", "context:\n  window: 0\n", "context:\n  window: 51\n",
                                  "context:\n  window: true\n", "context:\n  window: '5'\n",
                                  "context:\n  sensitive: {x: nosuchtype}\n", "context:\n  sensitive: [x]\n",
                                  "context:\n  sensitive: {x: 1}\n",
                                  "context:\n  sensitive: {1: tw_id}\n", "context:\n  not_sensitive: x\n",
                                  "context:\n  not_sensitive: [1]\n", "context:\n  disable: x\n",
                                  "context:\n  disable: [1]\n", "context: [1]\n"])
def test_context_invalid(text):
    with pytest.raises(ConfigError, match=r"context"):
        parse_config(text, env={})


def test_context_error_does_not_echo_value():
    # 格式錯誤（值不是字串）不回顯內容；類型不存在則會點名詞與類型，方便找到要改的那一筆
    with pytest.raises(ConfigError) as e:
        parse_config("context:\n  sensitive: {秘密詞: 12345}\n", env={})
    assert "秘密詞" not in str(e.value) and "12345" not in str(e.value)


def test_sensitive_accepts_any_builtin_and_custom_type():
    c = parse_config("custom:\n  - {name: 員工編號, pattern: 'E[0-9]{6}', action: mask}\n"
                     "context:\n  sensitive: {pin: password, contact: email, emp: 員工編號}\n", env={})
    assert c.context.field_words == {"pin": "password", "contact": "email", "emp": "員工編號"}


def test_sensitive_unknown_type_rejected():
    with pytest.raises(ConfigError, match="emp.*員工編號"):
        parse_config("context:\n  sensitive: {emp: 員工編號}\n", env={})


def test_disable_builtin_keyword_no_warning(caplog):
    c = parse_config("context:\n  disable: [password]\n", env={})
    assert c.context.keyword_off == frozenset({"password"})
    assert "不在內建提示中" not in caplog.text


@pytest.mark.parametrize("text,word", [
    ("context:\n  sensitive: {phone: email}\n", "phone"),          # 內建「是個資」提示詞
    ("context:\n  sensitive: {Order-ID: email}\n", "Order-ID"),    # 內建「不是個資」提示詞（正規化後相同）
    ("context:\n  sensitive: {password: email}\n", "password"),    # 內建欄位名稱
    ("context:\n  sensitive: {ACCESS_TOKEN: ubn}\n", "ACCESS_TOKEN"),
])
def test_sensitive_builtin_word_cannot_point_to_other_type(text, word):
    with pytest.raises(ConfigError, match=f"「{word}」.*內建"):
        parse_config(text, env={})


def test_sensitive_builtin_word_four_type_override_still_allowed():
    c = parse_config("context:\n  sensitive: {身分證: arc_id}\n", env={}).context
    assert key_hint("身分證", c) == ("sensitive", "arc_id")


def test_sensitive_duplicate_words_rejected():
    with pytest.raises(ConfigError, match="「Pin」.*「pin」.*重複"):
        parse_config("context:\n  sensitive: {Pin: password, pin: email}\n", env={})


def test_context_unknown_disable_warns(caplog):
    parse_config("context:\n  disable: [nosuchword]\n", env={})
    assert "nosuchword" not in caplog.text and caplog.records


def test_context_known_disable_does_not_warn(caplog):
    parse_config("context:\n  disable: [version, ID-No, 身分證]\n", env={})
    assert not caplog.records


def test_sensitive_duplicate_non_ascii_case_rejected():
    # 欄位名稱型的詞比對時整個轉小寫，ＰＩＮ碼 與 ｐｉｎ碼 是同一個詞
    with pytest.raises(ConfigError, match="「ＰＩＮ碼」.*「ｐｉｎ碼」.*重複"):
        parse_config("context:\n  sensitive: {'ＰＩＮ碼': password, 'ｐｉｎ碼': email}\n", env={})


def test_sensitive_builtin_keyword_error_says_field_name():
    with pytest.raises(ConfigError) as e:
        parse_config("context:\n  sensitive: {password: email}\n", env={})
    msg = str(e.value)
    assert "是內建欄位名稱" in msg and "身分證、居留證、信用卡號、手機" in msg and "tw_id" not in msg


def test_sensitive_builtin_hint_error_says_hint_word():
    with pytest.raises(ConfigError) as e:
        parse_config("context:\n  sensitive: {phone: email}\n", env={})
    msg = str(e.value)
    assert "是內建提示詞" in msg and "身分證、居留證、信用卡號、手機" in msg and "card_number" not in msg


def test_disable_builtin_keyword_warns_count_only(caplog):
    parse_config("context:\n  disable: [password, api_key, apikey, version]\n", env={})
    msgs = [r.getMessage() for r in caplog.records]
    assert "context.disable 暫停了 3 個內建欄位名稱（這些欄位的值不會再遮）" in msgs
    assert not any("password" in m or "api_key" in m for m in msgs)


def test_signing_key_env_default_and_custom():
    assert parse_config("").archive_signing_key_env == "ARCHIVE_SIGNING_KEY"
    assert parse_config("secrets:\n  archive_signing_key_env: SIGN\n").archive_signing_key_env == "SIGN"
