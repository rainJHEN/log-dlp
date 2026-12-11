"""AI 輔助：請 Google Gemini 依例子想一條認號碼的規則（只用標準函式庫）。

只送使用者自己輸入的例子、反例與名稱；不送貼上的 log。
key 只放在 `x-goog-api-key` 標頭，不進網址、錯誤訊息或 log；
出錯時 log 只記例外類型，不記 request／response 內容。
"""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Mapping

log = logging.getLogger("dlp")

DEFAULT_MODEL = "gemini-2.5-flash"
ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
MAX_PATTERN_LEN = 500
MAX_TEXT_LEN = 200
MAX_REPLY = 1_000_000

MSG_DISABLED = "AI 輔助未設定，請改用例子或進階"
MSG_UNREACHABLE = "AI 暫時連不上，請稍後再試，或改用例子、進階"
MSG_BAD_REPLY = "AI 這次的回覆看不懂，請再試一次，或改用例子、進階"


@dataclass(frozen=True)
class AiSuggestion:
    name: str
    pattern: str
    description: str


class AiError(Exception):
    """訊息為給使用者看的白話說明，不含 key、網址或例子。"""


def _env(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env


def _key(env: Mapping[str, str] | None) -> str:
    return (_env(env).get("GEMINI_API_KEY") or "").strip()


def ai_enabled(env: Mapping[str, str] | None = None) -> bool:
    return bool(_key(env))


def _prompt(examples: list[str], counter_examples: list[str], name: str | None) -> str:
    lines = [
        "請寫一條 Python re 模組可用的正規表示式（pattern），用來在 log 裡找出下列格式的號碼。",
        "規則：",
        "- 字元類別只用 ASCII 寫法 [0-9]、[A-Z]、[a-z]，不要用 \\d、\\w。",
        "- 開頭加 (?<![A-Za-z0-9])、結尾加 (?![A-Za-z0-9])，避免切到更長的字串。",
        "- 必須比對得到每一個「例子」，且不能比對到任何一個「反例」。",
        "- 另給一個簡短的台灣繁體中文名稱 name，以及白話說明 description，"
        "風格像「12 位數字，每 4 位用空白隔開」。",
        '只回傳 JSON，格式為 {"name": "...", "pattern": "...", "description": "..."}，不要其他文字。',
        "",
        "例子（JSON 陣列）：" + json.dumps(list(examples), ensure_ascii=False),
        "反例（JSON 陣列）：" + json.dumps(list(counter_examples), ensure_ascii=False),
    ]
    if name:
        lines.append("使用者取的名稱：" + json.dumps(name, ensure_ascii=False))
    return "\n".join(lines)


def _parse(raw: bytes) -> AiSuggestion:
    envelope = json.loads(raw.decode("utf-8"))
    text = envelope["candidates"][0]["content"]["parts"][0]["text"]
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError
    fields = {}
    for field in ("name", "pattern", "description"):
        value = data.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError
        fields[field] = value.strip()
    if len(fields["pattern"]) > MAX_PATTERN_LEN:
        raise ValueError
    if len(fields["name"]) > MAX_TEXT_LEN or len(fields["description"]) > MAX_TEXT_LEN:
        raise ValueError
    return AiSuggestion(**fields)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """不跟隨任何轉址：轉址會把 x-goog-api-key 標頭帶到別的主機（甚至降為 http）。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # 交給預設錯誤處理 → HTTPError，視為連不上


_OPENER = urllib.request.build_opener(_NoRedirect)


def _default_urlopen(req, timeout=None):
    return _OPENER.open(req, timeout=timeout)


def _build_request(examples, counter_examples, name, env) -> urllib.request.Request:
    model = (_env(env).get("GEMINI_MODEL") or "").strip() or DEFAULT_MODEL
    body = {
        "contents": [{"role": "user", "parts": [{"text": _prompt(examples, counter_examples, name)}]}],
        "generationConfig": {"responseMimeType": "application/json"},
    }
    return urllib.request.Request(
        ENDPOINT.format(model=urllib.parse.quote(model, safe="")),
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-goog-api-key": _key(env)},
        method="POST",
    )


def _call(examples, counter_examples, name, env, urlopen, timeout) -> AiSuggestion | str:
    """回傳建議，或出錯時回傳給使用者看的訊息（不在 except 內丟例外，免得夾帶原例外）。"""
    req = _build_request(examples, counter_examples, name, env)
    raw = None
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_REPLY + 1)
    except Exception as e:  # 逾時、HTTP 錯誤（含轉址）、網路錯誤
        log.warning("AI 輔助呼叫失敗：%s", type(e).__name__)
        if isinstance(e, urllib.error.HTTPError):
            e.close()
    del req
    if raw is None:
        return MSG_UNREACHABLE
    reason = None
    try:
        if len(raw) > MAX_REPLY:
            raise ValueError
        return _parse(raw)
    except Exception as e:  # 太大、不是 JSON、缺欄位、格式不對
        reason = type(e).__name__
    log.warning("AI 輔助回覆格式不對：%s", reason)
    return MSG_BAD_REPLY


def suggest(examples: list[str], counter_examples: list[str], name: str | None, *,
            env: Mapping[str, str] | None = None, urlopen=_default_urlopen,
            timeout: float = 20) -> AiSuggestion:
    if not ai_enabled(env):
        del env
        raise AiError(MSG_DISABLED)
    outcome = _call(examples, counter_examples, name, env, urlopen, timeout)
    del env  # 錯誤的 traceback 不留著含 key 的對照表
    if isinstance(outcome, str):
        raise AiError(outcome)
    return outcome
