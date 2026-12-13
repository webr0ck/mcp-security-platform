import json
import sqlite3
import time
import unittest
from unittest.mock import patch

import triage


class TestQueue(unittest.TestCase):
    def setUp(self) -> None:
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        triage.init(self.db)
        self.now = int(time.time()) - 10
        self.row = {"id": "123", "at": self.now, "level": 4, "recovered_at": None}
        self.page = {
            "source": "zabbix",
            "as_of": self.now,
            "partial": False,
            "events": [self.row],
        }

    def test_wazuh_only_report(self) -> None:
        triage.store(self.db, "zabbix", self.page)
        result = triage.report(self.db, "wazuh")
        self.assertEqual(list(result["sources"]), ["wazuh"])
        self.assertEqual(result["pending_total"], 0)
        self.assertEqual(result["pending"], [])

    def test_duplicate_recovery(self) -> None:
        for _ in range(2):
            triage.store(self.db, "zabbix", self.page)
        self.assertEqual(triage.report(self.db)["sources"]["zabbix"]["repeated"], 1)
        triage.decide(self.db, "zabbix", "123", "defer")
        self.assertEqual(triage.report(self.db)["pending_total"], 1)
        triage.decide(self.db, "zabbix", "123", "reviewed")
        triage.store(
            self.db,
            "zabbix",
            self.page
            | {
                "as_of": self.now + 5,
                "events": [self.row | {"recovered_at": self.now + 4}],
            },
        )
        with self.assertRaises(ValueError):
            triage.store(self.db, "zabbix", self.page)
        self.assertEqual(self.db.execute("select decision from cards").fetchone()[0], "reviewed")
        self.assertEqual(self.db.execute("select count(*) from history").fetchone()[0], 2)

    def test_atomic(self) -> None:
        triage.store(self.db, "zabbix", self.page)
        with self.assertRaises(ValueError):
            triage.store(
                self.db,
                "zabbix",
                self.page
                | {
                    "events": [
                        self.row | {"id": "111"},
                        self.row | {"at": self.now - 10},
                    ]
                },
            )
        self.assertEqual(triage.report(self.db)["pending_total"], 1)

    def test_missing_is_not_recovered(self) -> None:
        triage.store(self.db, "zabbix", self.page)
        triage.store(
            self.db,
            "zabbix",
            self.page
            | {"events": [self.row | {"id": str(i + 1)} for i in range(50)], "partial": True},
        )
        self.assertEqual(triage.report(self.db)["sources"]["zabbix"]["status"], "partial")
        with patch.object(triage, "rpc", side_effect=TimeoutError):
            triage.poll(self.db)
        result = triage.report(self.db)
        self.assertEqual(result["sources"]["zabbix"]["status"], "failed")
        self.assertTrue(result["pending"][0]["stale"])

    def test_catalog_and_invalid_result(self) -> None:
        catalog = {"tools": [{"name": "soc_zabbix_problems"}]}
        with patch.object(
            triage,
            "rpc",
            side_effect=[
                catalog,
                {"structuredContent": self.page | {"name": "private"}},
            ],
        ):
            triage.poll(self.db)
        result = triage.report(self.db)
        self.assertEqual(result["sources"]["wazuh"]["status"], "blocked")
        self.assertEqual(result["sources"]["zabbix"]["rejected"], 1)
        self.assertNotIn("private", str(result))
        with patch.object(
            triage,
            "rpc",
            side_effect=[catalog, {"structuredContent": self.page | {"events": []}}],
        ):
            triage.poll(self.db)
        self.assertEqual(triage.report(self.db)["sources"]["zabbix"]["status"], "ok")

    def test_gateway_text(self) -> None:
        block = {"type": "text", "text": json.dumps(self.page)}
        self.assertEqual(triage.read_page({"content": [block]}), self.page)
        for result in (
            {"content": [block, block]},
            {"content": [block], "structuredContent": {}},
            {"content": [block], "isError": True},
            {"content": [block | {"text": "```json"}]},
        ):
            with self.assertRaises(ValueError):
                triage.read_page(result)
        with patch.object(triage, "rpc", return_value={"tools": []}) as rpc:
            triage.poll(self.db, "wazuh")
            rpc.assert_called_once()
        self.assertEqual(triage.report(self.db)["sources"]["zabbix"]["status"], "unknown")
