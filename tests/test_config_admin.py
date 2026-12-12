import pytest

from log_dlp.config import BUILTIN_DEFAULTS, ConfigError, KeepEnds, parse_config
from log_dlp.detector.context import normalize_key

# v0.3.1 的 config/dlp.yaml（git show v0.3.1:config/dlp.yaml），一字不改
V031_CONFIG = r"""version: 1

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
    enabled: false            # 第 6 週啟用 AES-GCM 封存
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
"""

NHI_RULE = r"""custom:
  - name: 健保卡號
    pattern: '\d{4} \d{4} \d{4}'
    action: keep_ends
    front: 2
    back: 2
    description: 12 位數字，每 4 位用空白隔開
    examples: ["0000 1234 5678"]
    counter_examples: ["2026 1022 0912 35"]
"""


def test_v031_config_unchanged():
    cfg = parse_config(V031_CONFIG, env={})
    assert cfg.keep_ends == {} and cfg.builtin_paused == {}
    assert cfg.admin_enabled is True and cfg.admin_allow_from == ("127.0.0.1", "::1")
    assert cfg.allow_values == () and cfg.allow_paused_fields == ()
    assert cfg.allow_fields == {"rid", "trace_id"} and cfg.allow_patterns == ()
    assert cfg.builtin == {**BUILTIN_DEFAULTS, "ip": "report"}
    assert cfg.builtin == {
        "tw_id": "hmac", "arc_id": "hmac", "phone": "mask_phone", "email": "mask_email",
        "card_number": "keep_last4", "cvv": "drop", "password": "drop", "api_key": "drop",
        "jwt": "drop", "ip": "report", "ubn": "report",
    }


def test_builtin_mapping_keep_ends():
    cfg = parse_config("builtin:\n  card_number: {action: keep_ends, front: 0, back: 4}\n", env={})
    assert cfg.builtin["card_number"] == "keep_ends"
    assert cfg.keep_ends["card_number"] == KeepEnds(0, 4, "*")
    assert cfg.builtin_paused == {}


def test_builtin_keep_ends_custom_char():
    cfg = parse_config("builtin:\n  phone: {action: keep_ends, front: 2, back: 3, char: '#'}\n", env={})
    assert cfg.keep_ends == {"phone": KeepEnds(2, 3, "#")}


def test_builtin_paused():
    cfg = parse_config("builtin:\n  email: {action: mask_email, paused: true}\n", env={})
    assert cfg.builtin["email"] == "off"
    assert cfg.builtin_paused == {"email": "mask_email"}


def test_builtin_paused_keep_ends_keeps_params():
    cfg = parse_config("builtin:\n  card_number: {action: keep_ends, front: 1, back: 1, paused: true}\n", env={})
    assert cfg.builtin["card_number"] == "off"
    assert cfg.builtin_paused == {"card_number": "keep_ends"}
    assert cfg.keep_ends["card_number"] == KeepEnds(1, 1, "*")


def test_builtin_mapping_paused_false_is_active():
    cfg = parse_config("builtin:\n  email: {action: mask, paused: false}\n", env={})
    assert cfg.builtin["email"] == "mask" and cfg.builtin_paused == {}


def test_custom_keep_ends_and_metadata():
    cfg = parse_config(NHI_RULE, env={})
    rule = cfg.custom[0]
    assert rule.name == "健保卡號" and rule.action == "keep_ends"
    assert cfg.keep_ends["健保卡號"] == KeepEnds(2, 2, "*")
    assert rule.description == "12 位數字，每 4 位用空白隔開"
    assert rule.examples == ("0000 1234 5678",)
    assert rule.counter_examples == ("2026 1022 0912 35",)


def test_custom_without_metadata_defaults():
    cfg = parse_config("custom:\n  - {name: exam_ticket, pattern: 'EX[0-9]{8}', action: mask}\n", env={})
    rule = cfg.custom[0]
    assert rule.description is None and rule.examples == () and rule.counter_examples == ()
    assert cfg.keep_ends == {}


def test_allow_values_are_exact():
    cfg = parse_config('allowlist:\n  values: ["A1.3"]\n', env={})
    assert cfg.allow_values == ("A1.3",)
    assert any(p.fullmatch("A1.3") for p in cfg.allow_patterns)
    assert not any(p.fullmatch("A1x3") for p in cfg.allow_patterns)


def test_allow_values_merge_with_patterns():
    cfg = parse_config("allowlist:\n  patterns: ['ORD[0-9]+']\n  values: ['0912-345-678']\n", env={})
    assert len(cfg.allow_patterns) == 2
    assert any(p.fullmatch("ORD123") for p in cfg.allow_patterns)
    assert any(p.fullmatch("0912-345-678") for p in cfg.allow_patterns)


def test_allow_paused_fields_not_effective():
    cfg = parse_config("allowlist:\n  fields: [rid, trace_id]\n  paused_fields: [rid]\n", env={})
    assert cfg.allow_fields == {"trace_id"}
    assert cfg.allow_paused_fields == ("rid",)


def test_admin_section():
    cfg = parse_config("admin:\n  enabled: false\n  allow_from: [10.0.0.0/8, '::1', 192.168.1.5]\n", env={})
    assert cfg.admin_enabled is False
    assert cfg.admin_allow_from == ("10.0.0.0/8", "::1", "192.168.1.5")


def test_host_names_default_empty():
    assert parse_config("admin:\n  enabled: true\n", env={}).admin_host_names == ()
    assert parse_config(V031_CONFIG, env={}).admin_host_names == ()


def test_host_names_parsed_lowercase():
    cfg = parse_config("admin:\n  host_names: [Processor, log-dlp.internal]\n", env={})
    assert cfg.admin_host_names == ("processor", "log-dlp.internal")


@pytest.mark.parametrize("entries", ["['a b']", "['*']", "['']", "['127.0.0.1']", "['processor:8080']",
                                     "[3]", "processor"])
def test_host_names_rejects_bad_entry(entries):
    with pytest.raises(ConfigError) as e:
        parse_config(f"admin:\n  host_names: {entries}\n", env={})
    assert "admin.host_names" in str(e.value)


@pytest.mark.parametrize("text", [
    "builtin:\n  card_number: {action: keep_ends, back: 4}\n",
    "builtin:\n  card_number: {action: keep_ends, front: -1, back: 4}\n",
    "builtin:\n  card_number: {action: keep_ends, front: true, back: 4}\n",
    "builtin:\n  card_number: {action: keep_ends, front: 0, back: 51}\n",
    "builtin:\n  card_number: {action: keep_ends, front: 0, back: 4, char: '**'}\n",
    "builtin:\n  card_number: {action: keep_ends, front: 0, back: 4, char: ''}\n",
    "builtin:\n  card_number: keep_ends\n",
    "builtin:\n  email: {action: mask_email, paused: 'yes'}\n",
    "builtin:\n  email: {paused: true}\n",
    "builtin:\n  email: {action: nope}\n",
    "admin:\n  enabled: 'no'\n",
    "admin:\n  allow_from: ['not-an-ip']\n",
    "admin:\n  allow_from: 127.0.0.1\n",
    "admin: []\n",
    "custom:\n  - {name: phone, pattern: 'X', action: mask}\n",
    "custom:\n  - {name: r1, pattern: 'X', action: mask, examples: [1, 2]}\n",
    "custom:\n  - {name: r1, pattern: 'X', action: mask, examples: 'abc'}\n",
    "custom:\n  - {name: r1, pattern: 'X', action: mask, counter_examples: [null]}\n",
    "custom:\n  - {name: r1, pattern: 'X', action: mask, description: 3}\n",
    "custom:\n  - {name: r1, pattern: 'X', action: keep_ends, front: 1}\n",
    "allowlist:\n  values: [1]\n",
    "allowlist:\n  paused_fields: rid\n",
])
def test_invalid_values_raise(text):
    with pytest.raises(ConfigError):
        parse_config(text, env={})


def test_error_message_does_not_echo_value():
    with pytest.raises(ConfigError) as e:
        parse_config("admin:\n  allow_from: ['secret-host-xyz']\n", env={})
    assert "secret-host-xyz" not in str(e.value)


def test_context_keeps_words_as_written():
    cfg = parse_config('context:\n  sensitive: {"Member_ID": tw_id}\n  not_sensitive: ["Ship-No", "會員 編號"]\n'
                       "  disable: [訂單編號, 卡號]\n", env={})
    assert cfg.context.sensitive_words["Member_ID"] == "tw_id"
    assert cfg.context.sensitive_words["身分證"] == "tw_id"
    assert "卡號" not in cfg.context.sensitive_words
    assert {"Ship-No", "會員 編號", "order_id"} <= set(cfg.context.not_sensitive_words)
    assert "訂單編號" not in cfg.context.not_sensitive_words
    # 原文清單與正規化後的清單一一對應，偵測用的欄位不變
    assert {normalize_key(w) for w in cfg.context.sensitive_words} == set(cfg.context.sensitive)
    assert {normalize_key(w) for w in cfg.context.not_sensitive_words} == cfg.context.not_sensitive


def test_trusted_proxies_default_empty():
    assert parse_config("admin:\n  enabled: true\n", env={}).admin_trusted_proxies == ()


def test_trusted_proxies_parsed():
    cfg = parse_config("admin:\n  trusted_proxies: [172.19.0.1, 10.0.0.0/8, '::1']\n", env={})
    assert cfg.admin_trusted_proxies == ("172.19.0.1", "10.0.0.0/8", "::1")


@pytest.mark.parametrize("text", ["admin:\n  trusted_proxies: [not-an-ip]\n", "admin:\n  trusted_proxies: 172.19.0.1\n"])
def test_trusted_proxies_invalid(text):
    with pytest.raises(ConfigError, match="admin.trusted_proxies"):
        parse_config(text, env={})


def test_links_default():
    cfg = parse_config("admin:\n  enabled: true\n", env={})
    assert cfg.admin_site_url == "http://localhost:8000/"
    assert cfg.admin_kibana_url == "http://127.0.0.1:5601/"


def test_links_parsed():
    cfg = parse_config("admin:\n  site_url: https://a-b.trycloudflare.com/\n"
                       "  kibana_url: 'https://c-d.trycloudflare.com/app/dashboards#/view/dlp-demo'\n", env={})
    assert cfg.admin_site_url == "https://a-b.trycloudflare.com/"
    assert cfg.admin_kibana_url == "https://c-d.trycloudflare.com/app/dashboards#/view/dlp-demo"


@pytest.mark.parametrize("key", ["site_url", "kibana_url"])
@pytest.mark.parametrize("value", ["javascript:alert(1)", "ftp://x.example/", "'//x.example/'", "'http://a b/'", "123", "''"])
def test_links_invalid(key, value):
    with pytest.raises(ConfigError, match=f"admin.{key}"):
        parse_config(f"admin:\n  {key}: {value}\n", env={})
