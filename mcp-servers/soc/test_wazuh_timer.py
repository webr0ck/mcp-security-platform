import fcntl
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import call, patch

import triage
import wazuh_timer as timer


class ScheduledWatch(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(Path, "home", return_value=root))
        self.enterContext(patch.object(triage, "ROOT", root / "state"))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.addCleanup(os.umask, os.umask(0o077))
        self.now = 1_800_000_123
        self.enterContext(patch("time.time", side_effect=lambda: self.now))
        self.rpc = self.enterContext(
            patch.object(triage, "rpc", side_effect=self.answer)
        )
        self.key = root / ".config/soc-mcp/pi-reader.key"
        self.env = self.key.with_name("pi.env")
        client = {
            "url": "https://127.0.0.1/mcp",
            "headers": {"Authorization": "Bearer ${MCP_PLATFORM_TOKEN}"},
        }
        for path, value in {
            root / ".pi/agent/mcp.json": json.dumps(
                {"mcpServers": {"mcp-platform": client}}
            ),
            root / ".config/soc-mcp/mcp-gateway": "127.0.0.1\n",
            self.env: timer.PI_REFERENCE,
            self.key: "fixture-only\n",
        }.items():
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            path.write_text(value)
        self.cache = triage.ROOT / "watch"
        self.db = self.cache / "reviews.sqlite"
        self.latest = self.cache / "latest.json"

    def answer(self, method: str, params: dict) -> dict:
        if method == "tools/list":
            return {
                "tools": [{"name": "soc_wazuh_alerts"}, {"name": "soc_zabbix_problems"}]
            }
        row = {"id": "a" * 64, "at": self.now, "level": 12, "rule": 9876543}
        return {
            "structuredContent": {
                "source": "wazuh",
                "partial": False,
                "as_of": self.now,
                "events": [row],
            }
        }

    def test_one_call_cooldown_and_aggregate_only(self) -> None:
        self.assertEqual(timer.main(), 0)
        self.assertEqual(timer.main(), 0)
        self.assertNotIn("MCP_PLATFORM_TOKEN", os.environ)
        self.assertEqual(
            self.rpc.call_args_list,
            [
                call("tools/list", {}),
                call("tools/call", {"name": "soc_wazuh_alerts", "arguments": {}}),
            ],
        )
        data = self.latest.read_text()
        for private in ("fixture-only", "9876543", "a" * 64, "events"):
            self.assertNotIn(private, data)
        self.assertEqual(json.loads(data)["incidents"]["priority_review"], 1)
        for path in (self.db, self.latest, self.cache):
            self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_prunes_only_the_monitor_cache(self) -> None:
        triage.ROOT.mkdir()
        manual = triage.ROOT / "reviews.sqlite"
        manual.write_bytes(b"operator evidence")
        self.assertEqual(timer.main(), 0)
        self.now += timer.RETENTION + 1
        self.assertEqual(timer.main(), 0)
        self.assertEqual(manual.read_bytes(), b"operator evidence")
        with closing(sqlite3.connect(self.db)) as db:
            for table in ("checks", "wazuh_windows", "cards", "history"):
                self.assertEqual(
                    db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 1
                )
        self.now += 60
        with patch.object(timer, "MAX_DB", 4096):
            self.assertEqual(timer.main(), 1)
        self.assertEqual(self.rpc.call_count, 4)
        self.assertTrue(json.loads(self.latest.read_text())["stale"])

    def test_no_credential_or_path_fallback(self) -> None:
        self.key.chmod(0o644)
        self.assertEqual(timer.main(), 1)
        self.key.chmod(0o600)
        self.env.write_text("export MCP_PLATFORM_TOKEN=$(false)")
        self.assertEqual(timer.main(), 1)
        self.env.write_text(timer.PI_REFERENCE)
        self.key.unlink()
        self.key.symlink_to(self.env)
        self.assertEqual(timer.main(), 1)
        self.rpc.assert_not_called()

    def test_local_review_is_offline_and_cannot_overwrite_snapshot(self) -> None:
        import contextlib
        import io

        self.assertEqual(timer.main(), 0)
        before = self.latest.read_bytes()
        self.rpc.reset_mock()
        self.key.unlink()
        ref = "a" * 64
        self.assertEqual(timer.main(["--defer", ref]), 0)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(timer.main(["--queue"]), 0)
        self.assertEqual(json.loads(output.getvalue())["pending"][0]["decision"], "defer")
        self.assertEqual(timer.main(["--reviewed", ref]), 0)
        self.assertEqual(timer.main(["--reviewed", ref]), 1)
        self.assertEqual(timer.main(["--defer", "unknown"]), 1)
        self.assertEqual(before, self.latest.read_bytes())
        self.rpc.assert_not_called()

    def test_wrong_client_rejected(self) -> None:
        (Path.home() / ".config/soc-mcp/mcp-gateway").write_text("127.0.0.2")
        self.assertEqual(timer.main(), 1)
        self.rpc.assert_not_called()

    def test_refuses_overlap_and_linked_database(self) -> None:
        self.cache.mkdir(parents=True)
        lock = os.open(self.cache, os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(timer.main(), 1)
            self.assertFalse(self.latest.exists())
        finally:
            os.close(lock)
        self.db.symlink_to(self.env)
        self.assertEqual(timer.main(), 1)
        self.rpc.assert_not_called()
        self.assertEqual(self.env.read_text(), timer.PI_REFERENCE)

    def test_partial_then_failure_never_succeeds(self) -> None:
        page = self.answer("tools/call", {})["structuredContent"]
        original = page["events"][0]
        page.update(
            partial=True, events=[original | {"id": f"{i:064x}"} for i in range(50)]
        )
        self.rpc.side_effect = [
            self.answer("tools/list", {}),
            {"structuredContent": page},
            TimeoutError("fixture-only"),
        ]
        self.assertEqual(timer.main(), 2)
        self.assertTrue(json.loads(self.latest.read_text())["coverage"]["last_partial"])
        self.now += 60
        self.assertEqual(timer.main(), 1)
        self.assertEqual(
            json.loads(self.latest.read_text())["last_check"]["status"], "failed"
        )
        self.assertNotIn("fixture-only", self.latest.read_text())
        self.assertNotIn("MCP_PLATFORM_TOKEN", os.environ)
