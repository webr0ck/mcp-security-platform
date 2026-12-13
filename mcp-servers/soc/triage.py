"""Operator-side, one-shot MCP client. Decisions never leave this local database."""

import argparse
import ipaddress
import json
import os
import sqlite3
import ssl
import time
import urllib.request
from pathlib import Path

from soc_feed import MAX_BYTES, NoRedirect, decode, validate

ROOT = Path.home() / ".local/state/soc-mcp"
TOOLS = {"wazuh": "soc_wazuh_alerts", "zabbix": "soc_zabbix_problems"}


def rpc(method: str, params: dict) -> dict:
    token = os.environ["MCP_PLATFORM_TOKEN"]
    if not token or any(not "!" <= c <= "~" for c in token) or "$" in token or "`" in token:
        raise ValueError("load the resolved platform credential before polling")
    host = ipaddress.IPv4Address((Path.home() / ".config/soc-mcp/mcp-gateway").read_text().strip())
    ca = Path.home() / ".config/soc-mcp/mcp-platform-ca.crt"
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca)),
    )
    request = urllib.request.Request(
        f"https://{host}/mcp",
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
    )
    with opener.open(request, timeout=15) as response:
        body = response.read(MAX_BYTES + 1)
        if response.status != 200 or len(body) > MAX_BYTES:
            raise ValueError("bad response")
    result = decode(body)
    if result["id"] != 1 or result["jsonrpc"] != "2.0" or "error" in result:
        raise ValueError("gateway rejected request")
    return result["result"]


def init(db: sqlite3.Connection) -> None:
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS checks(
          source TEXT, checked INTEGER, status TEXT, added INTEGER, repeated INTEGER, rejected INTEGER);
        CREATE INDEX IF NOT EXISTS checks_by_time ON checks(source,checked);
        CREATE TABLE IF NOT EXISTS wazuh_windows(
          as_of INTEGER PRIMARY KEY, partial INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS complete_windows ON wazuh_windows(as_of) WHERE partial=0;
        CREATE TABLE IF NOT EXISTS wazuh_suffixes(
          as_of INTEGER PRIMARY KEY, first_second INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS cards(
          source TEXT, ref TEXT, at INTEGER, level INTEGER, rule INTEGER, recovered INTEGER,
          observed INTEGER, decision TEXT, decided INTEGER, PRIMARY KEY(source,ref));
        CREATE INDEX IF NOT EXISTS pending_time ON cards(source,at)
            WHERE decision IS NULL OR decision='defer';
        CREATE TABLE IF NOT EXISTS history(
          source TEXT, ref TEXT, observed INTEGER, level INTEGER, recovered INTEGER);
    """)


def store(db: sqlite3.Connection, source: str, page: dict) -> None:
    now = int(time.time())
    validate(source, page, now)
    stamp = page["as_of"]
    added = repeated = 0
    with db:
        db.execute("BEGIN IMMEDIATE")
        if source == "wazuh":
            previous = db.execute("SELECT max(as_of) FROM wazuh_windows").fetchone()[0]
            if previous is not None and stamp < previous:
                raise ValueError("older than last Wazuh snapshot")
            db.execute(
                """INSERT INTO wazuh_windows VALUES(?,?)
                ON CONFLICT(as_of) DO UPDATE SET partial=max(partial,excluded.partial)""",
                (stamp, page["partial"]),
            )
            if page["partial"]:
                times = [row["at"] for row in page["events"]]
                # The oldest second can contain more hits than the fixed page.
                first = stamp
                if times[0] <= stamp and times == sorted(times, reverse=True):
                    first = min(stamp, times[-1] + 1)
                db.execute(
                    """INSERT INTO wazuh_suffixes VALUES(?,?)
                    ON CONFLICT(as_of) DO UPDATE SET first_second=max(first_second,excluded.first_second)""",
                    (stamp, first),
                )
        for row in page["events"]:
            key = (source, row["id"])
            old = db.execute("SELECT * FROM cards WHERE source=? AND ref=?", key).fetchone()
            recovery = row.get("recovered_at")
            if old:
                if (old["at"], old["rule"]) != (row["at"], row.get("rule")):
                    raise ValueError("conflicting reference")
                if (old["level"], old["recovered"]) == (row["level"], recovery):
                    db.execute(
                        "UPDATE cards SET observed=max(observed,?) WHERE source=? AND ref=?",
                        (stamp, *key),
                    )
                    repeated += 1
                    continue
                if old["recovered"] or stamp <= old["observed"] or source == "wazuh":
                    raise ValueError("ambiguous transition")
                db.execute(
                    "UPDATE cards SET level=?,recovered=?,observed=? WHERE source=? AND ref=?",
                    (row["level"], recovery, stamp, *key),
                )
            else:
                db.execute(
                    "INSERT INTO cards VALUES(?,?,?,?,?,?,?,NULL,NULL)",
                    (*key, row["at"], row["level"], row.get("rule"), recovery, stamp),
                )
            db.execute(
                "INSERT INTO history VALUES(?,?,?,?,?)",
                (*key, stamp, row["level"], recovery),
            )
            added += 1
        db.execute(
            "INSERT INTO checks VALUES(?,?,?,?,?,0)",
            (source, now, "partial" if page["partial"] else "ok", added, repeated),
        )


def read_page(result: dict) -> dict:
    if result.get("isError", False) is not False:
        raise ValueError("tool error")
    page = result.get("structuredContent")
    if "content" in result:
        (block,) = result["content"]
        if block["type"] != "text":
            raise ValueError("unexpected content")
        text = decode(block["text"].encode())
        if "structuredContent" in result and json.dumps(page, sort_keys=True) != json.dumps(
            text, sort_keys=True
        ):
            raise ValueError("conflicting representations")
        return text
    if not isinstance(page, dict):
        raise ValueError("missing page")
    return page


def poll(db: sqlite3.Connection, source_filter: str | None = None) -> None:
    try:
        catalog = rpc("tools/list", {})
        if catalog.get("nextCursor"):
            raise ValueError("incomplete catalog")
        names = {tool["name"] for tool in catalog["tools"]}
    except Exception:
        names = None
    for source, name in TOOLS.items():
        if source_filter and source_filter != source:
            continue
        status = "failed" if names is None else "blocked"
        rejected = 0
        if names and name in names:
            status = "failed"
            try:
                result = rpc("tools/call", {"name": name, "arguments": {}})
                rejected = 1
                page = read_page(result)
                store(db, source, page)
                continue
            except sqlite3.Error:
                raise
            except Exception:
                pass
        with db:
            db.execute(
                "INSERT INTO checks VALUES(?,?,?,0,0,?)",
                (source, int(time.time()), status, rejected),
            )


def decide(db: sqlite3.Connection, source: str, ref: str, decision: str) -> None:
    if decision not in ("reviewed", "defer"):
        raise ValueError("invalid decision")
    with db:
        change = db.execute(
            """UPDATE cards SET decision=?,decided=?
            WHERE source=? AND ref=? AND recovered IS NULL
            AND (decision IS NULL OR (decision='defer' AND ?='reviewed'))""",
            (decision, int(time.time()), source, ref, decision),
        )
        if change.rowcount != 1:
            raise ValueError("unknown, recovered or previously reviewed event")


def report(db: sqlite3.Connection, source_filter: str | None = None) -> dict:
    checks = {}
    for source in TOOLS:
        if source_filter and source != source_filter:
            continue
        last = db.execute(
            "SELECT * FROM checks WHERE source=? ORDER BY rowid DESC LIMIT 1", (source,)
        ).fetchone()
        checks[source] = dict(last) if last else {"status": "unknown"}
        checks[source]["last_complete"] = db.execute(
            "SELECT max(checked) FROM checks WHERE source=? AND status='ok'", (source,)
        ).fetchone()[0]
    cards = []
    pending = "FROM cards WHERE recovered IS NULL AND (decision IS NULL OR decision='defer')"
    params = (source_filter,) if source_filter else ()
    if source_filter:
        pending += " AND source=?"
    total = db.execute("SELECT count(*) " + pending, params).fetchone()[0]
    for row in db.execute(
        "SELECT * "
        + pending
        + " ORDER BY CASE WHEN (source='wazuh' AND level>=12) OR (source='zabbix' AND level>=4) THEN 0 ELSE 1 END, at DESC LIMIT 50",
        params,
    ):
        urgent = row["level"] >= (12 if row["source"] == "wazuh" else 4)
        cards.append(
            dict(row)
            | {
                "stale": row["observed"] < int(time.time()) - 120
                or checks[row["source"]]["status"] != "ok",
                "proposal": "priority_review" if urgent else "review",
            }
        )
    return {"sources": checks, "pending": cards, "pending_total": total}


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--poll", action="store_true")
    action.add_argument("--mark", nargs=3, metavar=("SOURCE", "ID", "reviewed|defer"))
    parser.add_argument("--source", choices=TOOLS)
    args = parser.parse_args()
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    with sqlite3.connect(ROOT / "reviews.sqlite") as db:
        init(db)
        if args.poll:
            poll(db, args.source)
        if args.mark:
            decide(db, *args.mark)
        summary = report(db, args.source)
        print(json.dumps(summary))
        if args.poll and any(item["status"] != "ok" for item in summary["sources"].values()):
            raise SystemExit(2)
