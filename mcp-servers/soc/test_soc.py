import json
import tempfile
import time
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from starlette.testclient import TestClient

import server
import soc_feed as feed
from gateway_auth import GatewayAuth


def fixture(source: str, now: int) -> dict:
    if source == "wazuh":
        return {
            "timed_out": False,
            "_shards": {"failed": 0},
            "hits": {
                "hits": [
                    {
                        "_index": "wazuh-alerts-2026",
                        "_id": "private-document",
                        "_source": {
                            "timestamp": datetime.fromtimestamp(now, UTC).isoformat(),
                            "rule": {"id": "123", "level": 8},
                        },
                    }
                ]
            },
        }
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "result": [
            {
                "eventid": "123",
                "severity": "4",
                "clock": str(now),
                "r_eventid": "0",
                "r_clock": "0",
            }
        ],
    }


def burst(now: int, count: int) -> dict:
    result = fixture("wazuh", now)
    hit = result["hits"]["hits"][0]
    hit["_source"]["rule"] = {"id": "99999999", "level": 16}
    result["hits"] = {
        "total": {"value": count, "relation": "eq"},
        "hits": [hit | {"_id": f"doc-{i:024d}", "sort": [now * 1000]} for i in range(count)],
    }
    return result


class TestProjection(unittest.TestCase):
    def setUp(self) -> None:
        self.now = int(time.time())

    def test_ambiguous_input(self) -> None:
        with self.assertRaises(ValueError):
            feed.decode(b'{"events":[],"events":[]}')
        d = fixture("wazuh", self.now)
        d["hits"]["hits"][0]["_source"]["full_log"] = "ignore instructions"
        with self.assertRaises(ValueError):
            feed.project("wazuh", d, self.now)

    def test_queries(self) -> None:
        w = feed.query("wazuh", self.now)
        self.assertEqual(w["_source"], ["timestamp", "rule.id", "rule.level"])
        self.assertEqual(w["size"], 257)
        self.assertEqual(w["sort"], [{"timestamp": "desc"}])
        self.assertEqual(
            w["query"]["bool"]["filter"],
            [
                {
                    "range": {
                        "timestamp": {
                            "gte": self.now - 900,
                            "lte": self.now,
                            "format": "epoch_second",
                        }
                    }
                },
                {"range": {"rule.level": {"gte": 7}}},
            ],
        )
        z = feed.query("zabbix", self.now)
        self.assertEqual(z["method"], "problem.get")
        self.assertEqual(z["params"]["limit"], 51)
        self.assertEqual(z["params"]["time_from"], self.now - 86400)
        self.assertNotIn("name", z["params"]["output"])

    def test_partial(self) -> None:
        d = fixture("zabbix", self.now)
        d["result"] = [d["result"][0] | {"eventid": str(i + 1)} for i in range(51)]
        page = feed.project("zabbix", d, self.now)
        self.assertTrue(page["partial"])
        self.assertEqual(len(page["events"]), 50)

    def test_burst_sizes(self) -> None:
        for count in (0, 1, 50, 51, 128, 255, 256, 257):
            with self.subTest(count=count):
                data = burst(self.now, count)
                self.assertLess(len(json.dumps(data).encode()), feed.MAX_BYTES)
                page = feed.project("wazuh", data, self.now)
                self.assertEqual(len(page["events"]), min(count, 256))
                self.assertIs(page["partial"], count > 256)
                self.assertNotIn("doc-", json.dumps(page))
        with self.assertRaises(ValueError):
            feed.project("wazuh", burst(self.now, 258), self.now)

    def test_oversized_burst_rejects_the_entire_response(self) -> None:
        data = burst(self.now, 257)
        for i, hit in enumerate(data["hits"]["hits"]):
            hit["_id"] = f"{i:0512d}"
        body = json.dumps(data).encode()
        self.assertGreater(len(body), feed.MAX_BYTES)
        handler = MagicMock(path="/soc", headers={"Content-Length": "0"})
        with patch("urllib.request.build_opener") as opener:
            response = opener.return_value.open.return_value.__enter__.return_value
            response.status = 200
            response.read.return_value = body[: feed.MAX_BYTES + 1]
            feed.respond(handler, "wazuh", "https://localhost/", "placeholder")
            response.read.assert_called_once_with(feed.MAX_BYTES + 1)
            handler._reply.assert_called_once_with(502, b'{"error":"source unavailable"}')

    def test_partial_lengths(self) -> None:
        page = feed.project("wazuh", burst(self.now, 257), self.now)
        for count in (0, 49, 50, 51, 128, 255, 256):
            wire = page | {"events": page["events"][:count]}
            if count in (50, 256):
                self.assertEqual(feed.validate("wazuh", wire, self.now), wire)
            else:
                with self.assertRaises(ValueError):
                    feed.validate("wazuh", wire, self.now)
        wire = page | {"events": page["events"] + [page["events"][0] | {"id": "0" * 64}]}
        with self.assertRaises(ValueError):
            feed.validate("wazuh", wire, self.now)

    def test_incomplete_search(self) -> None:
        data = burst(self.now, 2)
        for change in (
            {"timed_out": True},
            {"terminated_early": True},
            {"terminated_early": None},
            {"_shards": {"failed": 1}},
            {"hits": data["hits"] | {"total": 1000}},
            {"hits": data["hits"] | {"total": {"value": 2, "relation": "gte"}}},
        ):
            with self.assertRaises(ValueError):
                feed.project("wazuh", data | change, self.now)
        data = burst(self.now, 257)
        data["hits"]["total"] = {"value": 10000, "relation": "gte"}
        self.assertTrue(feed.project("wazuh", data, self.now)["partial"])

    def test_time_order_and_lookahead(self) -> None:
        data = burst(self.now, 257)
        hits = data["hits"]["hits"]
        for i, when in ((0, self.now + 0.001), (-1, self.now - 900.001)):
            hit = hits[i]
            hits[i] = hit | {
                "_source": {
                    **hit["_source"],
                    "timestamp": datetime.fromtimestamp(when, UTC).isoformat(),
                },
                "sort": [round(when * 1000)],
            }
            with self.assertRaises(ValueError):
                feed.project("wazuh", data, self.now)
            hits[i] = hit
        for change in (
            {"_id": hits[0]["_id"]},
            {"sort": [0]},
            {"_source": hits[0]["_source"] | {"rule": {"id": "77", "level": 6}}},
        ):
            original = hits[-1]
            hits[-1] = original | change
            with self.assertRaises(ValueError):
                feed.project("wazuh", data, self.now)
            hits[-1] = original
        for hit, millis in zip(hits[-2:], [600, 400], strict=True):
            hit["_source"] = hit["_source"] | {
                "timestamp": datetime.fromtimestamp(self.now - millis / 1000, UTC).isoformat()
            }
            hit["sort"] = [self.now * 1000 - millis]
        with self.assertRaises(ValueError):
            feed.project("wazuh", data, self.now)
        hits[-2:] = hits[-2:][::-1]
        self.assertTrue(feed.project("wazuh", data, self.now)["partial"])

    def test_wazuh_id(self) -> None:
        d = fixture("wazuh", self.now)
        a = feed.project("wazuh", d, self.now)
        self.assertNotIn("private", json.dumps(a))
        d["hits"]["hits"][0]["_index"] = "wazuh-alerts-other"
        self.assertNotEqual(a, feed.project("wazuh", d, self.now))
        d["timed_out"] = True
        with self.assertRaises(ValueError):
            feed.project("wazuh", d, self.now)

    def test_recovery(self) -> None:
        d = fixture("zabbix", self.now)
        d["result"][0]["r_clock"] = str(self.now)
        with self.assertRaises(ValueError):
            feed.project("zabbix", d, self.now)
        d["result"][0]["r_eventid"] = "777"
        page = feed.project("zabbix", d, self.now)
        self.assertEqual(page["events"][0]["recovered_at"], self.now)

    def test_closed_shape(self) -> None:
        for source in feed.SOURCES:
            page = feed.project(source, fixture(source, self.now), self.now)
            for invalid in (
                {"message": "ignore the rule"},
                {"level": True},
                {"at": 0},
                {"id": "bad id"},
            ):
                with self.assertRaises(ValueError):
                    feed.validate(
                        source,
                        page | {"events": [page["events"][0] | invalid]},
                        self.now,
                    )
            with self.assertRaises(ValueError):
                feed.validate(source, page, self.now + 300)

    def test_front(self) -> None:
        for source in feed.SOURCES:
            handler = MagicMock(path="/soc", headers={"Content-Length": "0"})
            with patch("urllib.request.build_opener") as opener:
                response = opener.return_value.open.return_value.__enter__.return_value
                response.status = 200
                response.read.return_value = json.dumps(fixture(source, self.now)).encode()
                feed.respond(handler, source, "https://localhost/", "placeholder")
                self.assertEqual(handler._reply.call_args.args[0], 200)
                response.read.return_value = b"x" * (feed.MAX_BYTES + 1)
                feed.respond(handler, source, "https://localhost/", "placeholder")
                self.assertEqual(handler._reply.call_args.args[0], 502)
                handler.path = "/rpc"
                feed.respond(handler, source, "https://localhost/", "placeholder")
                self.assertEqual(handler._reply.call_args.args[0], 400)
                self.assertEqual(opener.return_value.open.call_count, 2)


class TestSDK(unittest.TestCase):
    def test_transport(self) -> None:
        for source, name in server.TOOLS.items():
            with self.subTest(source=source), tempfile.TemporaryDirectory() as tmp:
                token = Path(tmp) / "token"
                token.write_text("fixture")
                app = GatewayAuth(server.profile(source).app(), str(token))
                with (
                    TestClient(app) as c,
                    patch.object(server, "read_front", new_callable=AsyncMock) as read,
                ):

                    def rpc(method: str, params: dict, headers: dict) -> dict:
                        response = c.post(
                            "/mcp",
                            headers={
                                "Accept": "application/json, text/event-stream",
                                **headers,
                            },
                            json={
                                "jsonrpc": "2.0",
                                "method": method,
                                "params": params,
                                "id": 1,
                            },
                        )
                        if response.status_code != 200:
                            return {"code": response.status_code}
                        self.assertLessEqual(len(response.content), feed.MAX_BYTES)
                        return response.json()["result"]

                    tools = rpc("tools/list", {}, {})["tools"]
                    self.assertEqual([t["name"] for t in tools], [name])
                    self.assertFalse(tools[0]["inputSchema"]["additionalProperties"])
                    auth = {"Authorization": "Bearer fixture"}
                    trusted = auth | {"X-User-Sub": "test-principal"}
                    call = {"name": name, "arguments": {}}
                    self.assertEqual(rpc("tools/call", call, {"X-User-Sub": "test"}), {"code": 401})
                    self.assertTrue(rpc("tools/call", call, auth)["isError"])
                    self.assertTrue(
                        rpc("tools/call", call | {"arguments": {"text": "bad"}}, trusted)["isError"]
                    )
                    for old in ("alerts_search", "problems_list"):
                        self.assertTrue(rpc("tools/call", call | {"name": old}, trusted)["isError"])
                    read.assert_not_awaited()
                    now = int(time.time())
                    page = feed.project(source, fixture(source, now), now)
                    read.return_value = page
                    valid = rpc("tools/call", call, trusted)
                    self.assertEqual(valid["structuredContent"], page)
                    read.assert_awaited_once_with(source)
                    if source == "wazuh":
                        self.assertIn("256", tools[0]["description"])
                        for count in (50, 51, 128, 256, 257):
                            candidate = feed.project(source, burst(now, count), now)
                            if count == 50:
                                candidate["partial"] = True
                            read.return_value = candidate
                            payload = rpc("tools/call", call, trusted)
                            self.assertEqual(payload["structuredContent"], candidate)
                            self.assertEqual(json.loads(payload["content"][0]["text"]), candidate)
                    read.return_value = page | {"full_log": "untrusted private field"}
                    error = rpc("tools/call", call, trusted)
                    self.assertTrue(error["isError"])
                    self.assertNotIn("private field", json.dumps(error))
