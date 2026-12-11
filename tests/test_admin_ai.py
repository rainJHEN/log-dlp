import json
import logging
import socket
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from log_dlp.admin import ai
from log_dlp.admin.ai import AiError, AiSuggestion, ai_enabled, suggest

KEY = "AIzaFAKE-test-key-0123456789abcdef"
ENV = {"GEMINI_API_KEY": KEY}
PASTED_LOG = "2026-10-23 INFO 病患 王小明 健保卡 0000 1234 5678 已掛號"


class FakeResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self, n=-1):
        return self._body if n is None or n < 0 else self._body[:n]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def gemini_reply(obj) -> bytes:
    text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    return json.dumps({"candidates": [{"content": {"parts": [{"text": text}]}}]}).encode("utf-8")


GOOD = {"name": "健保卡號", "pattern": "(?<![A-Za-z0-9])[0-9]{4} [0-9]{4} [0-9]{4}(?![A-Za-z0-9])",
        "description": "12 位數字，每 4 位用空白隔開"}


class Recorder:
    def __init__(self, body=None, exc=None):
        self.body = body if body is not None else gemini_reply(GOOD)
        self.exc = exc
        self.calls = []

    def __call__(self, req, timeout=None):
        self.calls.append((req, timeout))
        if self.exc is not None:
            raise self.exc
        return FakeResponse(self.body)


def test_disabled_without_key():
    assert ai_enabled({}) is False
    assert ai_enabled({"GEMINI_API_KEY": "  "}) is False
    assert ai_enabled(ENV) is True
    rec = Recorder()
    with pytest.raises(AiError):
        suggest(["0000 1234 5678"], [], None, env={}, urlopen=rec)
    assert rec.calls == []  # 沒有 key 時不連網


def test_request_shape():
    rec = Recorder()
    suggest(["0000 1234 5678", "1111 2222 3333"], ["0912 345 678"], "健保卡號", env=ENV, urlopen=rec)
    assert len(rec.calls) == 1
    req, timeout = rec.calls[0]
    assert timeout == 20
    assert req.get_method() == "POST"
    assert KEY not in req.full_url
    assert req.full_url == ("https://generativelanguage.googleapis.com/v1beta/models/"
                            "gemini-2.5-flash:generateContent")
    headers = {k.lower(): v for k, v in req.header_items()}
    assert headers["x-goog-api-key"] == KEY
    assert headers["content-type"] == "application/json"
    body = req.data.decode("utf-8")
    payload = json.loads(body)
    assert payload["generationConfig"]["responseMimeType"] == "application/json"
    prompt = payload["contents"][0]["parts"][0]["text"]
    for s in ("0000 1234 5678", "1111 2222 3333", "0912 345 678", "健保卡號"):
        assert s in prompt
    assert "Python" in prompt and "re" in prompt
    assert "[0-9]" in prompt and "[A-Z]" in prompt and "[a-z]" in prompt
    assert "(?<![A-Za-z0-9])" in prompt and "(?![A-Za-z0-9])" in prompt
    assert "JSON" in prompt
    assert PASTED_LOG not in body and "王小明" not in body
    assert KEY not in body


def test_parses_json_reply():
    rec = Recorder()
    got = suggest(["0000 1234 5678"], [], None, env=ENV, urlopen=rec)
    assert got == AiSuggestion(name=GOOD["name"], pattern=GOOD["pattern"], description=GOOD["description"])


def test_custom_timeout_passed():
    rec = Recorder()
    suggest(["0000 1234 5678"], [], None, env=ENV, urlopen=rec, timeout=5)
    assert rec.calls[0][1] == 5


@pytest.mark.parametrize("case", ["timeout", "socket_timeout", "http403", "urlerror", "not_json",
                                  "envelope_not_json", "missing_field", "empty_field", "too_long",
                                  "no_candidates", "wrong_type"])
def test_errors_never_contain_key(case, caplog):
    caplog.set_level(logging.DEBUG)
    exc = None
    body = None
    if case == "timeout":
        exc = TimeoutError("timed out")
    elif case == "socket_timeout":
        exc = socket.timeout("timed out")
    elif case == "http403":
        exc = urllib.error.HTTPError("https://example.invalid/?key=" + KEY, 403,
                                     "Forbidden " + KEY, {}, None)
    elif case == "urlerror":
        exc = urllib.error.URLError("no route " + KEY)
    elif case == "not_json":
        body = gemini_reply("這不是 JSON " + KEY)
    elif case == "envelope_not_json":
        body = ("<html>" + KEY + "</html>").encode("utf-8")
    elif case == "missing_field":
        body = gemini_reply({"name": "x", "pattern": "[0-9]{4}"})
    elif case == "empty_field":
        body = gemini_reply({"name": "x", "pattern": "", "description": "d"})
    elif case == "too_long":
        body = gemini_reply({"name": "x", "pattern": "[0-9]" * 200, "description": "d"})
    elif case == "no_candidates":
        body = json.dumps({"error": {"message": KEY}}).encode("utf-8")
    elif case == "wrong_type":
        body = gemini_reply({"name": "x", "pattern": 123, "description": "d"})
    rec = Recorder(body=body, exc=exc)
    with pytest.raises(AiError) as ei:
        suggest(["0000 1234 5678"], ["9999"], None, env=ENV, urlopen=rec)
    msg = str(ei.value)
    assert KEY not in msg
    assert "0000 1234 5678" not in msg and "9999" not in msg
    assert "http" not in msg.lower()
    assert msg  # 白話訊息，非空
    assert KEY not in caplog.text
    assert "0000 1234 5678" not in caplog.text
    assert ei.value.__cause__ is None and ei.value.__context__ is None


def test_model_override():
    rec = Recorder()
    suggest(["0000 1234 5678"], [], None, env={**ENV, "GEMINI_MODEL": "x"}, urlopen=rec)
    assert rec.calls[0][0].full_url.endswith("/models/x:generateContent")


def test_blank_model_uses_default():
    rec = Recorder()
    suggest(["0000 1234 5678"], [], None, env={**ENV, "GEMINI_MODEL": " "}, urlopen=rec)
    assert "/models/gemini-2.5-flash:generateContent" in rec.calls[0][0].full_url


def test_reads_os_environ_by_default(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert ai_enabled() is False
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    assert ai_enabled() is True


def test_reply_too_large_is_rejected():
    big = gemini_reply({"name": "x", "pattern": "[0-9]{4}", "description": "d" * 10}) + b" " * ai.MAX_REPLY
    reads = []

    class Big(FakeResponse):
        def read(self, n=-1):
            reads.append(n)
            return super().read(n)

    with pytest.raises(AiError) as ei:
        suggest(["0000 1234 5678"], [], None, env=ENV, urlopen=lambda req, timeout=None: Big(big))
    assert str(ei.value) == ai.MSG_BAD_REPLY
    assert reads == [ai.MAX_REPLY + 1]


class _HttpErrFp:
    def __init__(self):
        self.closed = False

    def read(self, *a):
        return b""

    def close(self):
        self.closed = True


@pytest.mark.parametrize("case", ["http403", "not_json", "timeout"])
def test_error_keeps_no_context_or_key_in_frames(case):
    fp = _HttpErrFp()
    if case == "http403":
        exc = urllib.error.HTTPError("https://example.invalid/", 403, "Forbidden", {}, fp)

        def opener(req, timeout=None):
            raise exc
    elif case == "timeout":
        def opener(req, timeout=None):
            raise TimeoutError("timed out")
    else:
        def opener(req, timeout=None):
            return FakeResponse(gemini_reply("不是 JSON"))
    with pytest.raises(AiError) as ei:
        suggest(["0000 1234 5678"], [], None, env=ENV, urlopen=opener)
    err = ei.value
    assert err.__context__ is None and err.__cause__ is None
    if case == "http403":
        assert fp.closed
    tb = err.__traceback__
    while tb is not None:
        for v in tb.tb_frame.f_locals.values():
            try:
                text = repr(v) + str(v)
            except Exception:
                text = ""
            if isinstance(v, (dict, list, tuple)):
                text += repr(list(v.items()) if isinstance(v, dict) else list(v))
            assert KEY not in text, tb.tb_frame.f_code.co_name
        tb = tb.tb_next


def test_default_opener_does_not_follow_redirects(monkeypatch):
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def _any(self):
            hits.append((self.command, self.path, self.headers.get("x-goog-api-key")))
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/elsewhere" % self.server.server_port)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = _any

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        monkeypatch.setattr(ai, "ENDPOINT",
                            "http://127.0.0.1:%d/models/{model}:generateContent" % srv.server_port)
        monkeypatch.setenv("NO_PROXY", "*")
        monkeypatch.setenv("no_proxy", "*")
        with pytest.raises(AiError) as ei:
            suggest(["0000 1234 5678"], [], None, env=ENV, timeout=5)
        assert str(ei.value) == ai.MSG_UNREACHABLE
    finally:
        srv.shutdown()
        srv.server_close()
    assert len(hits) == 1
    assert hits[0][0] == "POST"
