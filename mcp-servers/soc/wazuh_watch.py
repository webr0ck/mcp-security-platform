"""Local Wazuh shift report. Poll only on explicit, bounded request."""

import argparse
import fcntl
import json
import os
import sqlite3
import time
from contextlib import closing

import triage
from soc_feed import WAZUH_WINDOW

INTERVAL = 60
DAY = 86400


def coverage(db: sqlite3.Connection, now: int) -> dict:
    first = db.execute(
        "SELECT min(as_of) FROM wazuh_windows WHERE as_of<=?", (now,)
    ).fetchone()[0]
    last = db.execute(
        "SELECT as_of,partial FROM wazuh_windows ORDER BY as_of DESC LIMIT 1"
    ).fetchone()
    complete = db.execute(
        "SELECT max(as_of) FROM wazuh_windows WHERE partial=0 AND as_of<=?", (now,)
    ).fetchone()[0]
    start = now - DAY
    tracked = max(start, first - WAZUH_WINDOW) if first is not None else now
    cursor = tracked
    gaps = seconds = 0
    # Count only windows returned in full. Overlap can cover an earlier partial page.
    for (stamp,) in db.execute(
        "SELECT as_of FROM wazuh_windows WHERE partial=0 AND as_of>? AND as_of<=? ORDER BY as_of",
        (start, now),
    ):
        missing = stamp - WAZUH_WINDOW - cursor
        if missing > 0:
            gaps += 1
            seconds += missing
        cursor = stamp
    tail = now - cursor
    # Measure only the indexed suffix independently of full-page coverage.
    end = start
    indexed = 0
    for left, right in db.execute(
        """SELECT CASE WHEN partial=0 THEN as_of-? ELSE first_second END AS lo, as_of
           FROM wazuh_windows LEFT JOIN wazuh_suffixes USING(as_of)
           WHERE as_of>? AND as_of<=? AND (partial=0 OR first_second IS NOT NULL)
           ORDER BY lo""",
        (WAZUH_WINDOW, start, now),
    ):
        indexed += max(0, right - max(left, end))
        end = max(end, right)
    if tail > WAZUH_WINDOW:
        gaps += 1
        seconds += tail - WAZUH_WINDOW
    return {
        "indexed_seconds": indexed,
        "unverified_tracked_seconds": now - tracked - indexed,
        "last_snapshot": last["as_of"] if last else None,
        "last_partial": bool(last["partial"]) if last else None,
        "last_complete": complete,
        "before_tracking_seconds": tracked - start,
        "expired_gaps": gaps,
        "expired_seconds": seconds,
        "awaiting_seconds": min(tail, WAZUH_WINDOW),
    }


def report(db: sqlite3.Connection) -> dict:
    now = int(time.time())
    since = now - DAY
    with db:
        db.execute("BEGIN")
        windows = coverage(db, now)
        last = db.execute(
            "SELECT checked,status FROM checks WHERE source='wazuh' ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        checks = dict(
            db.execute(
                """SELECT status,count(*) FROM checks
            WHERE source='wazuh' AND checked>? AND checked<=? GROUP BY status""",
                (since, now),
            )
        )
        volume = db.execute(
            """SELECT coalesce(sum(added),0) AS new_alerts,
                      coalesce(sum(repeated),0) AS duplicates,
                      count(*) FILTER(WHERE status='partial' AND repeated=0) AS partial_without_overlap
               FROM checks WHERE source='wazuh' AND checked>? AND checked<=?""",
            (since, now),
        ).fetchone()
        incidents = db.execute(
            """SELECT count(*) AS candidates,
                count(*) FILTER(WHERE highest>=12) AS priority_review,
                count(*) FILTER(WHERE highest<12) AS review,
                coalesce(sum(n),0) AS pending_alerts
            FROM (SELECT max(level) AS highest, count(*) AS n FROM cards
                WHERE source='wazuh' AND at>? AND at<=?
                  AND (decision IS NULL OR decision='defer')
                GROUP BY rule, at / ?)""",
            (since, now, WAZUH_WINDOW),
        ).fetchone()
        backlog = db.execute(
            """SELECT count(*) FROM cards WHERE source='wazuh' AND at<=?
            AND (decision IS NULL OR decision='defer')""",
            (since,),
        ).fetchone()[0]
    snapshot = windows["last_snapshot"]
    return {
        "period_end": now,
        "period_start": since,
        "last_check": dict(last) if last else {"status": "unknown"},
        "checks": checks,
        "volume": dict(volume),
        "stale": snapshot is None or not 0 <= now - snapshot <= 2 * INTERVAL,
        "coverage": windows,
        "incidents": dict(incidents),
        "older_pending_alerts": backlog,
    }


def run(db: sqlite3.Connection, cycles: int) -> int:
    degraded = False
    for _ in range(cycles):
        previous = db.execute(
            "SELECT max(checked) FROM checks WHERE source='wazuh'"
        ).fetchone()[0]
        if previous is not None:
            delay = previous + INTERVAL - time.time()
            if delay > 0:
                time.sleep(min(delay, INTERVAL))
        triage.poll(db, "wazuh")
        summary = report(db)
        print(json.dumps(summary), flush=True)
        if (
            summary["last_check"]["status"] != "ok"
            or summary["stale"]
            or summary["coverage"]["last_partial"]
        ):
            degraded = True
    return 2 if degraded else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--run", type=int, metavar="COUNT", help="take 1 to 1440 Wazuh snapshots"
    )
    args = parser.parse_args()
    if args.run is not None and not 1 <= args.run <= DAY // INTERVAL:
        parser.error("COUNT must be between 1 and 1440")
    os.umask(0o077)
    triage.ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    with closing(sqlite3.connect(triage.ROOT / "reviews.sqlite")) as db:
        triage.init(db)
        if args.run is None:
            print(json.dumps(report(db)))
            return 0
        lock = os.open(triage.ROOT, os.O_DIRECTORY)
        try:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise SystemExit("another Wazuh watch is running") from None
            return run(db, args.run)
        finally:
            os.close(lock)


if __name__ == "__main__":
    raise SystemExit(main())
