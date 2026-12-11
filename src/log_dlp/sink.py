import hashlib
import json
import math
import os
from datetime import datetime
from typing import Mapping

from elasticsearch import ApiError, Elasticsearch, TransportError

from log_dlp.config import Config, ConfigError


ANCHOR_INDEX = "archive-anchors"
PAGE_SIZE = 5000
MAX_ES_IDS = 200_000
PIT_KEEP_ALIVE = "1m"


class SinkUnavailable(Exception):
    pass


def doc_id(raw: dict) -> str:
    text = json.dumps(raw, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def _epoch_ms(t: datetime) -> int:
    """date 欄位 range 用的整數毫秒：ES 把 range 裡的數字一律當 epoch_millis，帶秒數的小數會被拒絕。"""
    return round(t.timestamp() * 1000)


def _secret(env: Mapping[str, str], name: str) -> str:
    value = env.get(name)
    if not value:
        raise ConfigError(f"環境變數 {name} 未設定")
    return value


def _epoch_seconds(value) -> float | None:
    """log 的 date（epoch 秒）轉成 float。閘門送的是數字；經過儲存層（ES 的 dlp-l3 pipeline）的 log
    是一般寫法的數字字串（例如 "1794397844.344588"），也要認得。其他（布林、日期字串、無限大）回 None。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value)
        except ValueError:
            return None
    else:
        return None
    return number if math.isfinite(number) else None


class EsSink:
    def __init__(self, url: str, index: str, *, basic_auth: tuple[str, str] | None = None,
                 api_key: str | None = None, ca_certs: str | None = None, client=None,
                 page_size: int = PAGE_SIZE, max_ids: int = MAX_ES_IDS):
        self.index = index
        self.page_size = page_size
        self.max_ids = max_ids
        self.client = client if client is not None else Elasticsearch(
            url, basic_auth=basic_auth, api_key=api_key, ca_certs=ca_certs)

    @classmethod
    def from_config(cls, cfg: Config, env: Mapping[str, str] | None = None) -> "EsSink":
        env = os.environ if env is None else env
        basic_auth = api_key = None
        if cfg.es_username is not None:
            basic_auth = (cfg.es_username, _secret(env, cfg.es_password_env))
        if cfg.es_api_key_env is not None:
            api_key = _secret(env, cfg.es_api_key_env)
        return cls(cfg.es_url, cfg.es_index, basic_auth=basic_auth, api_key=api_key, ca_certs=cfg.es_ca_cert)

    def write(self, docs: list[tuple[str, dict]]) -> list[int]:
        if not docs:
            return []
        operations = []
        for _id, doc in docs:
            operations.append({"index": {"_index": self.index, "_id": _id}})
            operations.append(doc)
        try:
            resp = self.client.bulk(operations=operations)
        except (ApiError, TransportError) as e:
            # 例外訊息可能含文件內容，只留類型
            raise SinkUnavailable(f"ES 無法寫入（{type(e).__name__}）") from None
        if not resp.get("errors"):
            return []
        return [i for i, item in enumerate(resp["items"]) if "error" in next(iter(item.values()))]

    def index_one(self, index: str, doc: dict, doc_id: str | None = None) -> None:
        """寫一筆文件到指定 index（例如封存錨點）；doc_id 有給時重送同一筆不會重複。"""
        kw = {"index": index, "document": doc}
        if doc_id is not None:
            kw["id"] = doc_id
        try:
            self.client.index(**kw)
        except (ApiError, TransportError) as e:
            raise SinkUnavailable(f"ES 無法寫入（{type(e).__name__}）") from None

    def search_archive_ids(self, code: str, start: datetime, end: datetime, limit: int) -> list[tuple[str, float | None]]:
        """時間範圍（log 的 date）內帶這個代號的 log：回傳 (封存編號, date) 依 date 由舊到新，最多 limit 筆。
        舊 index 在新 template 之前建立時，dlp.pseudonyms 可能被動態定成 text＋keyword 子欄位，兩個都查。
        沒有封存編號的文件（封存啟用前的舊 log）略過；date 不是數字（或數字字串）時回 None。"""
        query = {"bool": {
            "should": [{"term": {"dlp.pseudonyms": code}}, {"term": {"dlp.pseudonyms.keyword": code}}],
            "minimum_should_match": 1,
            "filter": [{"range": {"date": {"gte": _epoch_ms(start), "lte": _epoch_ms(end),
                                           "format": "epoch_millis"}}}],
        }}
        try:
            resp = self.client.search(index=self.index, query=query, size=limit,
                                      sort=[{"date": {"order": "asc"}}], _source=["dlp.archive_id", "date"])
        except (ApiError, TransportError) as e:
            # 例外訊息可能含代號，只留類型
            raise SinkUnavailable(f"ES 無法查詢（{type(e).__name__}）") from None
        out: list[tuple[str, float]] = []
        for hit in resp.get("hits", {}).get("hits", []):
            src = hit.get("_source") or {}
            dlp = src.get("dlp")
            archive_id = dlp.get("archive_id") if isinstance(dlp, dict) else None
            date = src.get("date")
            if not isinstance(archive_id, str):
                continue
            out.append((archive_id, _epoch_seconds(date)))
        return out

    def _pages(self, **kw):
        """用 search_after 一頁一頁讀完（kw 要帶 sort）；連不上丟 SinkUnavailable（不帶原始訊息）。"""
        after = None
        while True:
            args = dict(kw, size=self.page_size)
            if after is not None:
                args["search_after"] = after
            try:
                resp = self.client.search(**args)
            except (ApiError, TransportError) as e:
                raise SinkUnavailable(f"ES 無法查詢（{type(e).__name__}）") from None
            if isinstance(kw.get("pit"), dict) and isinstance(resp.get("pit_id"), str):
                kw["pit"]["id"] = resp["pit_id"]  # ES 可能換新的 point-in-time 編號，之後都用新的
            hits = resp.get("hits", {}).get("hits", [])
            yield from hits
            if len(hits) < self.page_size or "sort" not in hits[-1]:
                return
            after = hits[-1]["sort"]

    def anchors(self) -> list[dict]:
        """archive-anchors index 裡所有的簽章錨點（依 seq 由小到大）；index 還不存在時回空清單。"""
        return [hit.get("_source") or {} for hit in
                self._pages(index=ANCHOR_INDEX, query={"match_all": {}}, sort=[{"seq": {"order": "asc"}}],
                            ignore_unavailable=True)]

    def archive_ids(self, start: datetime | None, end: datetime | None) -> set[str] | None:
        """log 的 date 在 [start, end) 內、帶封存編號的文件的封存編號；start／end 為 None 表示那一端不限。
        超過 max_ids 筆時回 None（數量太多，不逐筆比對）。
        用 point-in-time 加 _shard_doc 分頁：不必依任何欄位排序（舊 index 可能把 dlp.archive_id 動態定成 text，
        依它排序會被 ES 拒絕），讀的過程中有新 log 寫入也不影響結果。"""
        filters: list[dict] = [{"exists": {"field": "dlp.archive_id"}}]
        bounds: dict = {}
        if start is not None:
            bounds["gte"] = _epoch_ms(start)
        if end is not None:
            bounds["lt"] = _epoch_ms(end)
        if bounds:
            filters.append({"range": {"date": {**bounds, "format": "epoch_millis"}}})
        try:
            pit = self.client.open_point_in_time(index=self.index, keep_alive=PIT_KEEP_ALIVE)["id"]
        except (ApiError, TransportError) as e:
            raise SinkUnavailable(f"ES 無法查詢（{type(e).__name__}）") from None
        pit_ref = {"id": pit, "keep_alive": PIT_KEEP_ALIVE}
        ids: set[str] = set()
        try:
            for hit in self._pages(pit=pit_ref, query={"bool": {"filter": filters}},
                                   sort=[{"_shard_doc": "asc"}], _source=["dlp.archive_id"]):
                dlp = (hit.get("_source") or {}).get("dlp")
                archive_id = dlp.get("archive_id") if isinstance(dlp, dict) else None
                if isinstance(archive_id, str):
                    ids.add(archive_id)
                    if len(ids) > self.max_ids:
                        return None
        finally:
            try:
                self.client.close_point_in_time(id=pit_ref["id"])
            except (ApiError, TransportError):
                pass  # 過了 keep_alive 會自己失效
        return ids
