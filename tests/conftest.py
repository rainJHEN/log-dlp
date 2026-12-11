import pytest

# 這些環境變數會改變閘門行為（金鑰、管理存取碼、AI 輔助、設定檔路徑、封存金鑰、主管存取碼）；
# 測試不受開發機上的設定影響，需要的測試自己用 monkeypatch 設定
_ISOLATED_ENV = ("DLP_PEPPER", "DLP_ADMIN_TOKEN", "GEMINI_API_KEY", "DLP_CONFIG",
                 "ARCHIVE_KEY", "ARCHIVE_SIGNING_KEY", "DLP_SUPERVISOR_TOKEN")


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch):
    for name in _ISOLATED_ENV:
        monkeypatch.delenv(name, raising=False)
