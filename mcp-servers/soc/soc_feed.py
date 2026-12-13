"""Fixed source queries and wire contract for the two SOC profiles (stdlib only)."""

import hashlib
import json
import re
import time
import urllib.request
from datetime import UTC, datetime
from typing import Any

WAZUH_LIMIT = 256
ZABBIX_LIMIT = 50
LEGACY_WAZUH_LIMIT = 50
MAX_BYTES = 131072
WAZUH_WINDOW = 900
SOURCES = ("wazuh", "zabbix")


def decode(body: bytes) -> dict:
    def unique(items: list) -> dict:
        obj = dict(items)
        if len(obj) != len(items):
            raise ValueError("ambiguous JSON")
        return obj

    result = json.loads(body, object_pairs_hook=unique)
    if type(result) is not dict:
        raise ValueError("expected JSON object")
    return result


def number(value: Any, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid numeric field")
    return value


def digits(value: Any) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,19}", value):
        raise ValueError("invalid identifier")
    return int(value)


def validate(source: str, page: dict, now: int) -> dict:
    if source not in SOURCES or set(page) != {"source", "as_of", "partial", "events"}:
        raise ValueError("invalid envelope")
    if page["source"] != source or type(page["partial"]) is not bool:
        raise ValueError("invalid source")
    stamp = number(page["as_of"], now - 120, now + 30)
    rows = page["events"]
    limit = WAZUH_LIMIT if source == "wazuh" else ZABBIX_LIMIT
    if type(rows) is not list or len(rows) > limit:
        raise ValueError("invalid result size")
    if page["partial"] and len(rows) != limit:
        if source != "wazuh" or len(rows) != LEGACY_WAZUH_LIMIT:
            raise ValueError("invalid partial size")
    seen = set()
    for row in rows:
        field = "rule" if source == "wazuh" else "recovered_at"
        if type(row) is not dict or set(row) != {"id", "at", "level", field}:
            raise ValueError("invalid fields")
        at = number(row["at"], 1, stamp + 30)
        if source == "wazuh":
            if not re.fullmatch("[a-f0-9]{64}", row["id"]) or at < stamp - WAZUH_WINDOW:
                raise ValueError("invalid alert")
            number(row["level"], 7, 16)
            number(row["rule"], 1, 99999999)
        else:
            if at < stamp - 86400 or not digits(row["id"]):
                raise ValueError("invalid event")
            number(row["level"], 2, 5)
            if row["recovered_at"] is not None:
                number(row["recovered_at"], at, stamp + 30)
        if row["id"] in seen:
            raise ValueError("duplicate record")
        seen.add(row["id"])
    return page


def query(source: str, now: int) -> dict:
    if source == "wazuh":
        return {
            "size": WAZUH_LIMIT + 1,
            "timeout": "4s",
            "_source": ["timestamp", "rule.id", "rule.level"],
            "sort": [{"timestamp": "desc"}],
            "query": {
                "bool": {
                    "filter": [
                        {
                            "range": {
                                "timestamp": {
                                    "gte": now - WAZUH_WINDOW,
                                    "lte": now,
                                    "format": "epoch_second",
                                }
                            }
                        },
                        {"range": {"rule.level": {"gte": 7}}},
                    ]
                }
            },
        }
    if source != "zabbix":
        raise ValueError("unknown source")
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "problem.get",
        "params": {
            "output": ["eventid", "clock", "severity", "r_eventid", "r_clock"],
            "recent": True,
            "time_from": now - 86400,
            "time_till": now,
            "severities": [2, 3, 4, 5],
            "sortfield": ["eventid"],
            "sortorder": "DESC",
            "limit": ZABBIX_LIMIT + 1,
        },
    }


def project(source: str, data: dict, now: int) -> dict:
    rows = []
    if source == "wazuh":
        if data["timed_out"] is not False or data.get("terminated_early", False) is not False:
            raise ValueError("incomplete search")
        number(data["_shards"]["failed"], 0, 0)
        hits = data["hits"]["hits"]
        if type(hits) is not list or len(hits) > WAZUH_LIMIT + 1:
            raise ValueError("invalid search")
        if "total" in data["hits"]:
            total = data["hits"]["total"]
            relation = "eq"
            if type(total) is dict:
                relation, total = total["relation"], total["value"]
            number(total, len(hits), 2**63 - 1)
            if relation not in ("eq", "gte") or (
                len(hits) <= WAZUH_LIMIT and (relation != "eq" or total != len(hits))
            ):
                raise ValueError("incomplete search")
        previous = datetime.fromtimestamp(now, UTC)
        earliest = datetime.fromtimestamp(now - WAZUH_WINDOW, UTC)
        seen = set()
        for hit in hits:
            item = hit["_source"]
            if set(item) != {"timestamp", "rule"} or set(item["rule"]) != {
                "id",
                "level",
            }:
                raise ValueError("unexpected alert fields")
            stamp = datetime.fromisoformat(item["timestamp"])
            if (
                stamp.tzinfo is None
                or re.search(r"[.,][0-9]{7}", item["timestamp"])
                or not earliest <= stamp <= previous
                or not 1 <= len(hit["_id"]) <= 512
                or len(hit["_index"]) > 255
                or not hit["_index"].startswith("wazuh-alerts-")
            ):
                raise ValueError("invalid alert reference")
            ref = hashlib.sha256((hit["_index"] + "\0" + hit["_id"]).encode()).hexdigest()
            # Check the lookahead hit too, before truncating timestamps and rows.
            previous = stamp
            at = int(stamp.timestamp())
            if "sort" in hit:
                millis = at * 1000 + stamp.microsecond // 1000
                if hit["sort"] != [millis] or type(hit["sort"][0]) is not int:
                    raise ValueError("timestamp sort mismatch")
            if ref in seen:
                raise ValueError("duplicate alert")
            seen.add(ref)
            rows.append(
                {
                    "id": ref,
                    "at": at,
                    "rule": number(digits(item["rule"]["id"]), 1, 99999999),
                    "level": number(item["rule"]["level"], 7, 16),
                }
            )
    elif source == "zabbix":
        if (
            "error" in data
            or data["id"] != 1
            or data["jsonrpc"] != "2.0"
            or type(data["result"]) is not list
            or len(data["result"]) > ZABBIX_LIMIT + 1
        ):
            raise ValueError("invalid problem response")
        for item in data["result"]:
            if set(item) != {"eventid", "clock", "severity", "r_eventid", "r_clock"}:
                raise ValueError("unexpected problem fields")
            recovery = digits(item["r_clock"])
            rid = item["r_eventid"]
            if bool(recovery) != (rid is not None and bool(digits(rid))):
                raise ValueError("ambiguous recovery")
            rows.append(
                {
                    "id": item["eventid"],
                    "at": digits(item["clock"]),
                    "level": digits(item["severity"]),
                    "recovered_at": recovery or None,
                }
            )
    limit = WAZUH_LIMIT if source == "wazuh" else ZABBIX_LIMIT
    page = {
        "source": source,
        "as_of": now,
        "partial": len(rows) > limit,
        "events": rows[:limit],
    }
    return validate(source, page, now)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def respond(handler: Any, source: str, url: str, auth: str, context: Any = None) -> None:
    handler.close_connection = True
    if (
        handler.path != "/soc"
        or handler.headers.get("Content-Length") != "0"
        or "Transfer-Encoding" in handler.headers
    ):
        return handler._reply(400)
    try:
        now = int(time.time())
        request = urllib.request.Request(
            url,
            data=json.dumps(query(source, now)).encode(),
            headers={"Authorization": auth, "Content-Type": "application/json"},
        )
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            NoRedirect(),
            urllib.request.HTTPSHandler(context=context),
        )
        with opener.open(request, timeout=6) as response:
            body = response.read(MAX_BYTES + 1)
            if response.status != 200 or len(body) > MAX_BYTES:
                raise ValueError("invalid upstream response")
            page = project(source, decode(body), now)
    except Exception:
        return handler._reply(502, b'{"error":"source unavailable"}')
    return handler._reply(200, json.dumps(page).encode())
