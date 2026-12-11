import logging

import pytest

from log_dlp.config import (BUILTIN_DEFAULTS, BUILTIN_PREFIXES, PEPPER_MIN_LEN, PREFIX_RE, ConfigError,
                            default_config, parse_config)

NHI = "custom:\n  - name: 健保卡號\n    pattern: 'NHI[0-9]{8}'\n    action: hmac\n    prefix: NHI_\n"


def _custom(prefix, action="hmac", name="健保卡號"):
    line = "" if prefix is None else f"    prefix: '{prefix}'\n"
    return f"  - name: {name}\n    pattern: 'X[0-9]{{4}}'\n    action: {action}\n{line}"


def test_builtin_prefixes():
    cfg = default_config(env={})
    assert cfg.hmac_prefix["tw_id"] == "ID_" and cfg.hmac_prefix["arc_id"] == "ARC_"
    assert cfg.hmac_prefix["card_number"] == "CARD_" and cfg.hmac_prefix["phone"] == "PHONE_"
    assert cfg.hmac_prefix["email"] == "EMAIL_" and cfg.hmac_prefix["api_key"] == "API_KEY_"
    assert set(BUILTIN_PREFIXES) == set(BUILTIN_DEFAULTS) and cfg.hmac_prefix == BUILTIN_PREFIXES
    assert all(PREFIX_RE.fullmatch(p) for p in BUILTIN_PREFIXES.values())


def test_custom_hmac_prefix():
    cfg = parse_config(NHI, env={})
    assert cfg.hmac_prefix["健保卡號"] == "NHI_" and cfg.custom[0].prefix == "NHI_"
    assert cfg.hmac_prefix["tw_id"] == "ID_"


def test_custom_without_prefix_has_no_entry():
    cfg = parse_config("custom:\n" + _custom(None, action="mask"), env={})
    assert cfg.custom[0].prefix is None and "健保卡號" not in cfg.hmac_prefix


def test_custom_mask_rule_with_valid_prefix_is_kept():
    cfg = parse_config("custom:\n" + _custom("NHI_", action="mask"), env={})
    assert cfg.custom[0].prefix == "NHI_" and cfg.hmac_prefix["健保卡號"] == "NHI_"


def test_custom_hmac_without_prefix_loads_as_mask(caplog):
    text = "custom:\n  - name: 健保卡號\n    pattern: 'SECRETPAT[0-9]{4}'\n    action: hmac\n"
    with caplog.at_level(logging.WARNING, logger="dlp"):
        cfg = parse_config(text, env={})
    assert cfg.custom[0].action == "hmac" and cfg.custom[0].prefix is None
    assert "健保卡號" not in cfg.hmac_prefix
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1 and "custom[0]" in caplog.text and "SECRETPAT" not in caplog.text


@pytest.mark.parametrize("text", [
    "custom:\n" + _custom("nhi_"),
    "custom:\n" + _custom("NHI"),
    "custom:\n" + _custom("_"),
    "custom:\n" + _custom("ABCDEFGHIJKL_"),
    "custom:\n" + _custom("健_"),
    "custom:\n" + _custom("ID_"),
    "custom:\n" + _custom("NHI_") + _custom("NHI_", name="會員編號"),
    "custom:\n  - {name: a, pattern: 'X', action: hmac, prefix: 12}\n",
])
def test_prefix_rules(text):
    with pytest.raises(ConfigError, match=r"custom\[[01]\]") as e:
        parse_config(text, env={})
    assert "NHI" not in str(e.value) and "ABCDEFGHIJKL" not in str(e.value)


@pytest.mark.parametrize("prefix", ["N_", "NHI_", "A1_B_", "ABCDEFGHIJK_"])
def test_prefix_ok(prefix):
    assert parse_config("custom:\n" + _custom(prefix), env={}).hmac_prefix["健保卡號"] == prefix


@pytest.mark.parametrize("rules", [
    _custom("A_", name="a") + _custom("B_", name="a"),                      # 兩條假名化同名
    _custom("A_", name="a") + _custom(None, action="mask", name="a"),      # 假名化 + 遮罩同名
    _custom(None, action="mask", name="a") + _custom("A_", name="a"),      # 順序相反
    _custom("A_", action="mask", name="a") + _custom(None, action="mask", name="a"),  # 有前綴的遮罩
])
def test_duplicate_name_with_pseudonym_rejected(rules):
    with pytest.raises(ConfigError, match=r"custom\[1\]（a）") as e:
        parse_config("custom:\n" + rules, env={})
    assert "A_" not in str(e.value) and "B_" not in str(e.value)


def test_duplicate_name_without_pseudonym_still_loads():
    cfg = parse_config("custom:\n" + _custom(None, action="mask", name="a") + _custom(None, action="drop", name="a"),
                       env={})
    assert [r.name for r in cfg.custom] == ["a", "a"] and "a" not in cfg.hmac_prefix


def test_prefix_validated_even_when_not_hmac():
    with pytest.raises(ConfigError, match=r"custom\[0\]"):
        parse_config("custom:\n" + _custom("bad", action="mask"), env={})


def test_lookup_enabled():
    assert default_config(env={}).admin_lookup_enabled is True
    assert parse_config("admin:\n  lookup_enabled: false\n", env={}).admin_lookup_enabled is False
    assert parse_config("admin:\n  lookup_enabled: true\n", env={}).admin_lookup_enabled is True
    with pytest.raises(ConfigError, match=r"admin\.lookup_enabled"):
        parse_config("admin:\n  lookup_enabled: 'no'\n", env={})


def test_pepper_min_length(caplog):
    short = "s" * 30 + "#"  # 31 字元
    assert len(short) == PEPPER_MIN_LEN - 1
    with caplog.at_level(logging.WARNING, logger="dlp"):
        assert default_config(env={"DLP_PEPPER": short}).pepper is None
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1 and short not in caplog.text and "s" * 30 not in caplog.text
    with pytest.raises(ConfigError) as e:
        parse_config("admin:\n  lookup_enabled: 'no'\n", env={"DLP_PEPPER": short})
    assert short not in str(e.value)

    ok = "k" * PEPPER_MIN_LEN
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="dlp"):
        assert default_config(env={"DLP_PEPPER": ok}).pepper == ok
    assert not caplog.records

    padded = " " + "p" * 30 + " "  # 32 字元（含前後空白）照原樣計算、不去除
    assert default_config(env={"DLP_PEPPER": padded}).pepper == padded
    assert default_config(env={"DLP_PEPPER": " " + "p" * 30}).pepper is None


def test_pepper_argument_follows_same_rule(caplog):
    with caplog.at_level(logging.WARNING, logger="dlp"):
        assert default_config(pepper="g" * 31, env={}).pepper is None
    assert caplog.records and "g" * 31 not in caplog.text
    assert default_config(pepper="g" * 32, env={}).pepper == "g" * 32


def test_no_pepper_no_warning(caplog):
    with caplog.at_level(logging.WARNING, logger="dlp"):
        assert default_config(env={}).pepper is None
        assert default_config(env={"DLP_PEPPER": ""}).pepper is None
    assert not caplog.records


# v0.4.0 的 config/dlp.yaml（git show v0.4.0:config/dlp.yaml），一字不改
V040_CONFIG = r"""version: 1

input:
  message_key: log            # log 內文所在欄位（Fluent Bit 預設為 log）

output:
  elasticsearch:
    url: http://elasticsearch:9200
    index: logs-redacted
    # 以下選填；ES 有開帳密／TLS 時使用
    # username: elastic
    # password_env: ELASTIC_PASSWORD
    # api_key_env: ES_API_KEY       # 與帳密擇一
    # ca_cert: /etc/dlp/ca.crt
  archive:
    enabled: false            # AES-GCM 封存（尚未啟用）
    dir: /data/archive

secrets:                      # 只寫環境變數名稱，值放 .env
  pepper_env: DLP_PEPPER          # HMAC 假名用
  archive_key_env: ARCHIVE_KEY      # AES-GCM 封存用（與 .env.example 一致）

# 內建類型：預設全部開啟；這裡只用來改處理方式或關閉
builtin:
  tw_id:       hmac           # 身分證
  arc_id:      hmac           # 居留證
  phone:       mask_phone     # 09**-***-678
  email:       mask_email     # w***@example.com
  card_number: keep_last4     # ****-****-****-5539
  cvv:         drop
  password:    drop
  api_key:     drop
  jwt:         drop
  ubn:         report         # 統一編號：只記錄不遮
  # ip: off                   # off = 關閉此類型

detection:
  checksum: true              # false = 只看長相（第一輪行為，用於前後對比）

# 上下文：看欄位名稱與號碼前面的字判斷是不是個資（只作用於身分證、居留證、卡號、手機）
context:
  enabled: true               # false = 回到第二輪行為（用於前後對比）
  window: 10                  # 句子中往前看幾個字元
  not_sensitive: []           # 增加「不是個資」提示，例如 [shipment_no]
  sensitive: {}               # 增加「是個資」提示並指定類型，例如 {員工身分證: tw_id}
  disable: []                 # 關掉內建提示，例如 [version]

# 自訂規則：公司專屬的敏感編號
custom: []
  # - name: exam_ticket         # 准考證號：看長相
  #   pattern: 'EX\d{8}'
  #   action: mask
  # - name: member_no           # 會員編號：看欄位名稱
  #   field: member_no
  #   action: hmac
  # - name: glued_card          # 卡號與其他數字黏在一起（例如直接接 CVV）時，內建規則會放行；需要擋就打開這條
  #   pattern: '(?<![0-9])[0-9]{16,22}(?![0-9])'   # 不經過檢查碼，範圍太寬會連訂單編號一起遮
  #   action: mask

# 白名單：誤判時排除
allowlist:
  fields: [rid, trace_id]     # 這些欄位的值一律不處理
  patterns: []                # 符合的值一律不處理

# 設定調整畫面（http://127.0.0.1:8080/admin）
admin:
  enabled: true               # false = 關掉畫面與管理 API（回 404）
  # 只接受這些來源位址打開畫面（IP 或網段）。docker compose 部署時，從本機瀏覽器打進容器的請求
  # 來源是 compose 內部網路的閘道位址（docker network inspect sec-scanner_default 看 Gateway），
  # 不是 127.0.0.1，所以要列出來。同一台電腦上的其他容器經 host.docker.internal 連進來時也是這個來源，
  # 所以 127.0.0.1、::1 以外的來源一律要先打開閘門啟動時印出的網址（帶存取碼）：
  #   docker compose logs processor   找「設定畫面網址」那一行
  # 8080 仍只開在 127.0.0.1，別台電腦連不到。
  allow_from: [127.0.0.1, "::1", 172.19.0.1]
"""


def test_v040_config_unchanged():
    cfg = parse_config(V040_CONFIG, env={})
    assert cfg.custom == () and cfg.admin_lookup_enabled is True
    assert cfg.hmac_prefix == BUILTIN_PREFIXES and cfg.builtin["tw_id"] == "hmac"


@pytest.mark.parametrize("action, prefix", [("hmac", "NHI_"), ("mask", "NHI_")])
def test_pseudonym_rule_name_rejects_colon(action, prefix):
    with pytest.raises(ConfigError) as e:
        parse_config("custom:\n" + _custom(prefix, action=action, name="'健保:卡號'"), env={})
    assert "custom[0]" in str(e.value)


def test_hmac_without_prefix_name_may_contain_colon():
    # v0.4.0 相容（Ruling 2、16）：沒前綴的假名化規則等同遮罩，不算代號，名稱可含冒號
    cfg = parse_config("custom:\n  - {name: 'nhi:card', pattern: 'X[0-9]{4}', action: hmac}\n", env={})
    assert cfg.custom[0].name == "nhi:card" and "nhi:card" not in cfg.hmac_prefix


def test_duplicate_name_with_hmac_without_prefix_loads():
    cfg = parse_config("custom:\n" + _custom(None, name="a") + _custom(None, action="mask", name="a"), env={})
    assert [r.action for r in cfg.custom] == ["hmac", "mask"] and "a" not in cfg.hmac_prefix


def test_non_pseudonym_rule_name_may_contain_colon():
    cfg = parse_config("custom:\n" + _custom(None, action="mask", name="'健保:卡號'"), env={})
    assert cfg.custom[0].name == "健保:卡號"
