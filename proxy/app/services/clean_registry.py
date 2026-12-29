"""Bind the reserved publication name to a reviewed, dedicated server."""

import json
import os
from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

MANIFEST = Path(__file__).with_name("clean-publish.json")


def publication_target(body: dict[str, Any]) -> str:
    """Only site configuration can choose the server and its approved port."""
    try:
        server = str(UUID(os.environ["CLEAN_PUBLICATION_SERVER_ID"]))
        port = int(os.environ["CLEAN_PUBLICATION_PORT"])
        expected = json.loads(MANIFEST.read_bytes())
        if server != os.environ["CLEAN_PUBLICATION_SERVER_ID"] or port != 9443:
            raise ValueError
    except (KeyError, ValueError, OSError):
        raise HTTPException(503, "Publication registration is not configured") from None
    expected["upstream_url"] = f"https://clean-control.darkfabric.home.arpa:{port}/mcp"
    if json.dumps(body, sort_keys=True) != json.dumps(expected, sort_keys=True):
        raise HTTPException(422, "Publication manifest differs from the reviewed release")
    return server


async def lock_publication_server(db: AsyncSession, server: str, body: dict[str, Any]) -> None:
    """Serialize registration with server review changes."""
    result = await db.execute(
        text(
            """
            SELECT server_id FROM server_registry
            WHERE server_id = :sid AND deleted_at IS NULL AND status = 'approved'
              AND scan_status = 'passed' AND scan_commit = :revision
              AND github_repo_url = :repo AND upstream_url = :url
            FOR UPDATE
            """
        ),
        {
            "sid": server,
            "revision": body["source_commit"],
            "repo": body["source_repo"],
            "url": body["upstream_url"],
        },
    )
    if result.fetchone() is None:
        raise HTTPException(422, "Publication server or scanned revision unavailable")
    linked = await db.execute(
        text("SELECT tool_id FROM tool_registry WHERE server_id = :sid OR name = :name LIMIT 1"),
        {"sid": server, "name": "clean_publish"},
    )
    if linked.fetchone() is not None:
        raise HTTPException(409, "Publication requires a dedicated server and unique tool")
