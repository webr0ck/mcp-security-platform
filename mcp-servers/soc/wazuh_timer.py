"""One scheduled Pi/Wazuh check with a private rolling cache and local summary."""

import argparse
import fcntl
import ipaddress
import json
import os
import sqlite3
import stat
import tempfile
import time
from contextlib import closing
from pathlib import Path

import triage
import wazuh_watch as watch
from soc_feed import decode

MAX_DB = 96 * 1024 * 1024
RETENTION = watch.DAY + 3600
PI_REFERENCE = 'export MCP_PLATFORM_TOKEN="$(cat "$HOME/.config/soc-mcp/pi-reader.key" 2>/dev/null)"'


def private(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        meta = os.fstat(fd)
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid != os.getuid()
            or meta.st_mode & 0o077
            or not 0 < meta.st_size <= 65536
        ):
            raise ValueError("invalid private profile")
        return os.read(fd, meta.st_size)
    finally:
        os.close(fd)


def credential() -> str:
    config = Path.home() / ".config"
    gateway = ipaddress.IPv4Address(
        private(config / "soc-mcp/mcp-gateway").decode().strip()
    )
    if not gateway.is_private:
        raise ValueError("expected private gateway")
    pi = decode(private(Path.home() / ".pi/agent/mcp.json"))["mcpServers"][
        "mcp-platform"
    ]
    if pi["url"] != f"https://{gateway}/mcp" or pi["headers"] != {
        "Authorization": "Bearer ${MCP_PLATFORM_TOKEN}"
    }:
        raise ValueError("wrong Pi target")
    profile = config / "soc-mcp"
    # Match the existing key reference without running shell code or sourcing the profile.
    lines = private(profile / "pi.env").decode().splitlines()
    if [line.strip() for line in lines if "MCP_PLATFORM_TOKEN" in line] != [
        PI_REFERENCE
    ]:
        raise ValueError("unexpected Pi credential source")
    return private(profile / "pi-reader.key").decode("ascii").removesuffix("\n")


def poll_once(db: sqlite3.Connection) -> dict:
    page_size = db.execute("PRAGMA page_size").fetchone()[0]
    cap = MAX_DB // page_size
    if db.execute(f"PRAGMA max_page_count={cap}").fetchone()[0] > cap:
        raise ValueError("cache over limit")
    db.execute("PRAGMA temp_store=MEMORY")
    triage.init(db)
    now = int(time.time())
    cutoff = now - RETENTION
    with db:
        db.execute("DELETE FROM checks WHERE checked < ?", (cutoff,))
        db.execute("DELETE FROM wazuh_windows WHERE as_of < ?", (cutoff,))
        db.execute("DELETE FROM wazuh_suffixes WHERE as_of < ?", (cutoff,))
        db.execute("DELETE FROM cards WHERE at < ?", (cutoff,))
        db.execute("DELETE FROM history WHERE observed < ?", (cutoff,))
    previous = db.execute(
        "SELECT max(checked) FROM checks WHERE source='wazuh'"
    ).fetchone()[0]
    if previous is None or now >= previous + watch.INTERVAL:
        os.environ["MCP_PLATFORM_TOKEN"] = credential()
        try:
            triage.poll(db, "wazuh")
        finally:
            del os.environ["MCP_PLATFORM_TOKEN"]
    return watch.report(db)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--queue", action="store_true")
    actions.add_argument("--reviewed", metavar="ID")
    actions.add_argument("--defer", metavar="ID")
    args = parser.parse_args(argv if argv is not None else [])
    local = args.queue or args.reviewed is not None or args.defer is not None
    os.umask(0o077)
    # Never prune the operator's manual review queue.
    root = triage.ROOT / "watch"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    meta = root.lstat()
    if (
        not stat.S_ISDIR(meta.st_mode)
        or meta.st_uid != os.getuid()
        or meta.st_mode & 0o077
    ):
        return 1
    lock = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 1
        path = root / "reviews.sqlite"
        try:
            if path.exists(follow_symlinks=False):
                info = path.lstat()
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or info.st_uid != os.getuid()
                    or info.st_mode & 0o077
                ):
                    raise ValueError("untrusted cache")
            if local:
                mode = "ro" if args.queue else "rw"
                with closing(sqlite3.connect(f"{path.as_uri()}?mode={mode}", uri=True)) as db:
                    db.row_factory = sqlite3.Row
                    if args.queue:
                        print(json.dumps(triage.report(db, "wazuh")))
                    else:
                        decision = "reviewed" if args.reviewed is not None else "defer"
                        triage.decide(db, "wazuh", getattr(args, decision), decision)
                return 0
            with closing(sqlite3.connect(path)) as db:
                summary = poll_once(db)
            status = summary["last_check"]["status"]
            code = (
                1
                if status not in ("ok", "partial")
                else 2
                if (summary["stale"] or summary["coverage"]["last_partial"])
                else 0
            )
        except (
            KeyError,
            TypeError,
            ValueError,
            OSError,
            sqlite3.Error,
            RecursionError,
        ):
            if local:
                return 1
            summary = {
                "period_end": int(time.time()),
                "last_check": {"status": "failed"},
                "stale": True,
            }
            code = 1
        with tempfile.NamedTemporaryFile(dir=root, delete=False) as tmp:
            tmp.write(json.dumps(summary).encode())
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp.name, root / "latest.json")
        return code
    finally:
        os.close(lock)


if __name__ == "__main__":
    import sys

    raise SystemExit(main(sys.argv[1:]))
