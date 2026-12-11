import pytest
from elastic_transport import ApiResponseMeta, HttpHeaders, NodeConfig

from log_dlp.config import ConfigError, parse_config
from log_dlp.sink import EsSink, SinkUnavailable, doc_id


class FakeClient:
    def __init__(self, items=None, exc=None): self.items, self.exc, self.calls = items, exc, []
    def bulk(self, operations, **kw):
        self.calls.append(operations)
        if self.exc: raise self.exc
        return {"errors": any("error" in i["index"] for i in self.items), "items": self.items}


def test_doc_id_stable_and_order_independent():
    assert doc_id({"a": 1, "b": "x"}) == doc_id({"b": "x", "a": 1}) and len(doc_id({})) == 32
    assert doc_id({"a": 1}) != doc_id({"a": 2})


def test_write_returns_rejected_positions():
    c = FakeClient(items=[{"index": {"status": 201}}, {"index": {"status": 400, "error": {"type": "mapper_parsing_exception"}}}])
    assert EsSink("http://es", "logs-redacted", client=c).write([("a", {"x": 1}), ("b", {"x": 2})]) == [1]
    assert c.calls[0][0] == {"index": {"_index": "logs-redacted", "_id": "a"}}
    assert c.calls[0] == [{"index": {"_index": "logs-redacted", "_id": "a"}}, {"x": 1},
                          {"index": {"_index": "logs-redacted", "_id": "b"}}, {"x": 2}]


def test_write_all_accepted_and_empty_batch():
    c = FakeClient(items=[{"index": {"status": 200}}, {"index": {"status": 201}}])
    assert EsSink("http://es", "i", client=c).write([("a", {}), ("b", {})]) == []
    c = FakeClient(items=[])
    assert EsSink("http://es", "i", client=c).write([]) == [] and c.calls == []


def test_connection_error_raises_unavailable():
    from elasticsearch import ConnectionError as EsConnErr
    with pytest.raises(SinkUnavailable) as e:
        EsSink("http://es", "i", client=FakeClient(exc=EsConnErr("A123456789"))).write([("a", {})])
    assert "A123456789" not in str(e.value)
    assert e.value.__cause__ is None and e.value.__suppress_context__


@pytest.mark.parametrize("make", [
    lambda: __import__("elasticsearch").ConnectionTimeout("A123456789"),
    lambda: __import__("elasticsearch").ApiError(
        "A123456789", meta=ApiResponseMeta(status=503, http_version="1.1", headers=HttpHeaders(),
                                           duration=0.0, node=NodeConfig("http", "es", 9200)),
        body={"error": "A123456789"}),
])
def test_timeout_and_whole_request_failure_raise_unavailable(make):
    with pytest.raises(SinkUnavailable) as e:
        EsSink("http://es", "i", client=FakeClient(exc=make())).write([("a", {})])
    assert "A123456789" not in str(e.value) and "A123456789" not in repr(e.value)


def test_from_config_auth(monkeypatch):
    seen = {}
    monkeypatch.setattr("log_dlp.sink.Elasticsearch", lambda url, **kw: seen.update(url=url, **kw))
    cfg = parse_config("output:\n  elasticsearch:\n    username: elastic\n    password_env: ELASTIC_PASSWORD\n", env={})
    EsSink.from_config(cfg, env={"ELASTIC_PASSWORD": "pw"})
    assert seen["basic_auth"] == ("elastic", "pw")
    with pytest.raises(ConfigError) as e:
        EsSink.from_config(cfg, env={})
    assert "ELASTIC_PASSWORD" in str(e.value)


def test_from_config_api_key_ca_and_no_auth(monkeypatch):
    seen = []
    monkeypatch.setattr("log_dlp.sink.Elasticsearch", lambda url, **kw: seen.append(dict(url=url, **kw)))
    cfg = parse_config("output:\n  elasticsearch:\n    url: https://es:9200\n    api_key_env: ES_API_KEY\n"
                       "    ca_cert: /etc/dlp/ca.crt\n", env={})
    sink = EsSink.from_config(cfg, env={"ES_API_KEY": "k"})
    assert seen[0]["url"] == "https://es:9200" and seen[0]["api_key"] == "k"
    assert seen[0]["ca_certs"] == "/etc/dlp/ca.crt" and seen[0].get("basic_auth") is None
    assert sink.index == "logs-redacted"
    with pytest.raises(ConfigError) as e:
        EsSink.from_config(cfg, env={"OTHER": "k"})
    assert "ES_API_KEY" in str(e.value)
    EsSink.from_config(parse_config("", env={}), env={})
    assert seen[-1].get("basic_auth") is None and seen[-1].get("api_key") is None


class FakeIndexClient:
    def __init__(self, exc=None): self.exc, self.calls = exc, []
    def index(self, **kw):
        self.calls.append(kw)
        if self.exc: raise self.exc
        return {"result": "created"}


def test_index_one_writes_single_doc_with_id():
    c = FakeIndexClient()
    EsSink("http://es", "logs-redacted", client=c).index_one("archive-anchors", {"seq": 3}, doc_id="3")
    assert c.calls == [{"index": "archive-anchors", "id": "3", "document": {"seq": 3}}]


def test_index_one_without_id_and_failure_is_unavailable():
    from elasticsearch import ConnectionError as EsConnErr
    c = FakeIndexClient()
    EsSink("http://es", "i", client=c).index_one("x", {"a": 1})
    assert c.calls == [{"index": "x", "document": {"a": 1}}]
    with pytest.raises(SinkUnavailable) as e:
        EsSink("http://es", "i", client=FakeIndexClient(exc=EsConnErr("A123456789"))).index_one("x", {})
    assert "A123456789" not in str(e.value)
