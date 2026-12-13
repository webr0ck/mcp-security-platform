import contextlib
import fcntl
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

import triage
import wazuh_watch as watch


class TestCredential(unittest.TestCase):
    def test_unexpanded_shell_exports_never_leave_client(self) -> None:
        for value in (
            "$(cat /example)",
            "${EXAMPLE}",
            "`example`",
            "one two",
            "line\n",
        ):
            with (
                patch.dict(os.environ, MCP_PLATFORM_TOKEN=value),
                self.assertRaisesRegex(ValueError, "resolved platform credential"),
            ):
                triage.rpc("tools/list", {})


class TestWatch(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(self.tmp)
        self.enterContext(patch.object(triage, "ROOT", self.root))
        self.now = 1_800_000_500
        self.enterContext(patch("time.time", side_effect=lambda: self.now))
        self.sleep = self.enterContext(patch("time.sleep", side_effect=self.advance))
        self.rpc = self.enterContext(patch.object(triage, "rpc"))
        self.catalog = {"tools": [{"name": "soc_wazuh_alerts"}, {"name": "unrelated"}]}
        self.db = self.enterContext(
            contextlib.closing(sqlite3.connect(self.root / "reviews.sqlite"))
        )
        triage.init(self.db)
        self.addCleanup(os.umask, os.umask(0o077))

    def advance(self, seconds: int) -> None:
        self.now += int(seconds)

    def page(self, count: int = 1) -> dict:
        return {
            "source": "wazuh",
            "as_of": self.now,
            "partial": count == 50,
            "events": [
                {"id": f"{i:064x}", "at": self.now, "rule": 345678, "level": 8}
                for i in range(count)
            ],
        }

    def invoke(self, *args: str, expected: int = 0) -> list[dict]:
        output = io.StringIO()
        with (
            patch("sys.argv", ["wazuh_watch.py", *args]),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(watch.main(), expected)
        return [json.loads(line) for line in output.getvalue().splitlines()]

    def test_resume_overlap_and_privacy(self) -> None:
        page = self.page(50)
        self.rpc.side_effect = [self.catalog, {"structuredContent": page}] * 3
        self.invoke("--run", "1", expected=2)
        first, last = self.invoke("--run", "2", expected=2)
        self.assertEqual(first["checks"], {"partial": 2})
        self.assertEqual(last["checks"], {"partial": 3})
        self.assertEqual(last["incidents"]["pending_alerts"], 50)
        self.assertEqual(last["incidents"]["candidates"], 1)
        self.assertIsNone(last["coverage"]["last_complete"])
        self.assertEqual(last["coverage"]["expired_seconds"], 120)
        self.assertEqual(self.sleep.call_args_list, [call(60), call(60)])
        self.assertEqual(
            self.rpc.call_args_list,
            [
                call("tools/list", {}),
                call("tools/call", {"name": "soc_wazuh_alerts", "arguments": {}}),
            ]
            * 3,
        )
        self.assertNotIn("345678", str(last))
        self.assertNotIn(page["events"][0]["id"], str(last))
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM history").fetchone()[0], 50
        )

    def test_suffixes_exclude_boundary_and_do_not_promote_partial(self) -> None:
        page = self.page(50)
        page["events"][-1]["at"] -= 101
        triage.store(self.db, "wazuh", page)
        self.advance(60)
        page["as_of"] = self.now
        triage.store(self.db, "wazuh", page)
        report = watch.report(self.db)
        c = report["coverage"]
        self.assertEqual((c["indexed_seconds"], c["unverified_tracked_seconds"]), (160, 800))
        self.assertIsNone(c["last_complete"])
        self.assertTrue(c["last_partial"])
        self.assertEqual(report["volume"], {
            "new_alerts": 50, "duplicates": 50, "partial_without_overlap": 1,
        })
        triage.store(self.db, "wazuh", self.page(0))
        self.assertIsNone(watch.report(self.db)["coverage"]["last_complete"])
        self.advance(1)
        triage.store(self.db, "wazuh", self.page(0))
        self.assertEqual(watch.report(self.db)["coverage"]["indexed_seconds"], 900)
        self.advance(watch.DAY)
        self.assertEqual(watch.report(self.db)["coverage"]["indexed_seconds"], 0)

    def test_no_credit_for_legacy_unsorted_future_or_tied_seconds(self) -> None:
        self.db.execute("INSERT INTO wazuh_windows VALUES(?,1)", (self.now - 100,))
        self.db.commit()
        for i, offsets in enumerate([(0, 0), (-120, -100), (1, -100)]):
            page = self.page(50)
            for j, event in enumerate(page["events"]):
                event["id"] = f"{100*i+j:064x}"
                event["at"] += offsets[int(j > 0)]
            triage.store(self.db, "wazuh", page)
            self.advance(60)
        self.assertEqual(watch.report(self.db)["coverage"]["indexed_seconds"], 0)

    def test_switch_from_legacy_page_preserves_decisions_and_deduplicates(self) -> None:
        old = self.page(50)
        triage.store(self.db, "wazuh", old)
        triage.decide(self.db, "wazuh", old["events"][0]["id"], "reviewed")
        self.advance(60)
        expanded = self.page(256)
        for i, row in enumerate(expanded["events"]):
            row["at"] -= max(60, i)
        expanded["partial"] = True
        triage.store(self.db, "wazuh", expanded)
        report = watch.report(self.db)
        self.assertEqual(report["volume"]["duplicates"], 50)
        self.assertEqual(report["incidents"]["pending_alerts"], 255)
        self.assertEqual(report["coverage"]["indexed_seconds"], 254)
        self.assertIsNone(report["coverage"]["last_complete"])
        self.advance(60)
        expanded.update(as_of=self.now, partial=False)
        triage.store(self.db, "wazuh", expanded)
        report = watch.report(self.db)
        self.assertEqual(report["coverage"]["last_complete"], self.now)
        self.assertEqual(report["coverage"]["indexed_seconds"], 900)
        self.assertEqual(report["incidents"]["pending_alerts"], 255)

    def test_gap_and_recovery_after_downtime(self) -> None:
        triage.store(self.db, "wazuh", self.page(0))
        self.advance(1500)
        late = watch.report(self.db)
        self.assertTrue(late["stale"])
        self.assertEqual(late["coverage"]["expired_seconds"], 600)
        self.assertEqual(late["coverage"]["awaiting_seconds"], 900)
        triage.store(self.db, "wazuh", self.page(0))
        self.advance(60)
        triage.store(self.db, "wazuh", self.page(0))
        fresh = watch.report(self.db)
        self.assertFalse(fresh["stale"])
        self.assertEqual(fresh["coverage"]["expired_gaps"], 1)
        self.assertEqual(fresh["coverage"]["expired_seconds"], 600)
        self.assertEqual(fresh["coverage"]["awaiting_seconds"], 0)
        self.assertEqual(fresh["coverage"]["last_complete"], self.now)

    def test_conflicts_roll_back_checkpoint(self) -> None:
        first = self.page()
        triage.store(self.db, "wazuh", first)
        self.advance(60)
        with self.assertRaises(ValueError):
            triage.store(self.db, "wazuh", self.page())
        self.assertEqual(
            watch.report(self.db)["coverage"]["last_snapshot"], first["as_of"]
        )
        triage.store(self.db, "wazuh", self.page(0))
        with self.assertRaises(ValueError):
            triage.store(self.db, "wazuh", first)
        self.assertEqual(watch.report(self.db)["coverage"]["last_snapshot"], self.now)

    def test_failures_do_not_claim_coverage_or_leak_content(self) -> None:
        self.rpc.side_effect = [
            {"tools": []},
            TimeoutError("private"),
            self.catalog,
            {"structuredContent": self.page() | {"unexpected": "private"}},
        ]
        results = self.invoke("--run", "3", expected=2)
        last = results[-1]
        self.assertEqual(last["checks"], {"blocked": 1, "failed": 2})
        self.assertIsNone(last["coverage"]["last_snapshot"])
        self.assertEqual(last["coverage"]["before_tracking_seconds"], watch.DAY)
        self.assertTrue(last["stale"])
        self.assertNotIn("private", str(results))

    def test_local_report_priorities_backlog_and_decisions(self) -> None:
        page = self.page(5)
        rows = page["events"]
        rows[1]["level"] = 12
        rows[2]["rule"] += 1
        rows[3]["at"] -= 900
        triage.store(self.db, "wazuh", page)
        triage.decide(self.db, "wazuh", rows[4]["id"], "reviewed")
        triage.decide(self.db, "wazuh", rows[3]["id"], "defer")
        self.assertEqual(
            self.invoke()[0]["incidents"],
            {"candidates": 3, "priority_review": 1, "review": 2, "pending_alerts": 4},
        )
        self.advance(watch.DAY)
        summary = self.invoke()[0]
        self.assertEqual(summary["incidents"]["candidates"], 0)
        self.assertEqual(summary["older_pending_alerts"], 4)
        self.assertEqual(summary["coverage"]["expired_seconds"], watch.DAY - 900)
        self.rpc.assert_not_called()

    def test_lock_and_limits(self) -> None:
        lock = os.open(self.root, os.O_DIRECTORY)
        self.addCleanup(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX)
        with self.assertRaisesRegex(SystemExit, "already|another"):
            self.invoke("--run", "1")
        with contextlib.redirect_stderr(io.StringIO()):
            for arg in ("0", "-1", "1441"):
                with self.assertRaises(SystemExit):
                    self.invoke("--run", arg)
        self.rpc.assert_not_called()

    def test_complete_empty_result(self) -> None:
        self.rpc.side_effect = [self.catalog, {"structuredContent": self.page(0)}]
        summary = self.invoke("--run", "1")[0]
        self.assertEqual(summary["checks"], {"ok": 1})
        self.assertEqual(
            summary["coverage"]["before_tracking_seconds"], watch.DAY - 900
        )
        self.assertEqual(summary["coverage"]["expired_seconds"], 0)
        self.assertEqual(summary["coverage"]["last_complete"], self.now)
        self.assertFalse(summary["stale"])
