"""Exercise the reserved registration path without a registry or network."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.routers.tools import register_tool
from app.services import auditor, clean_registry, sbom

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize(
    "case", ["agent", "unset", "changed", "scan", "shared", "old_address", "ok"]
)
async def test_registration(tmp_path, monkeypatch, case):
    server = str(uuid4())
    body = dict(
        name="clean_publish",
        version="0.1.0",
        schema={"type": "object"},
        description="Test",
        upstream_url="https://clean-control.darkfabric.home.arpa:9443/mcp",
        source_repo="https://example.invalid/review",
        source_commit="a" * 40,
    )
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(dict(body, upstream_url="http://placeholder.invalid")))
    monkeypatch.setattr(clean_registry, "MANIFEST", manifest)
    monkeypatch.setenv("CLEAN_PUBLICATION_SERVER_ID", server)
    monkeypatch.setenv("CLEAN_PUBLICATION_PORT", "9443")
    if case == "unset":
        monkeypatch.delenv("CLEAN_PUBLICATION_SERVER_ID")
    if case == "old_address":
        body["upstream_url"] = "https://10.77.20.10:9443/mcp"
    if case == "changed":
        body["source_commit"] = "b" * 40
    request = SimpleNamespace(
        state=SimpleNamespace(client_roles=["agent" if case == "agent" else "admin"]),
        json=AsyncMock(return_value=body),
    )
    monkeypatch.setattr(auditor, "run_static_analysis", AsyncMock(return_value={}))
    monkeypatch.setattr(auditor, "run_llm_analysis", AsyncMock(return_value={}))
    monkeypatch.setattr(auditor, "_scan_risk_floor", AsyncMock(return_value={"floor": 0}))
    monkeypatch.setattr(sbom, "generate_cyclonedx_sbom", Mock(return_value=({}, "hash", "sig")))
    monkeypatch.setattr(sbom, "publish_to_artifactory", AsyncMock())
    monkeypatch.setattr("mcp_audit_logger.MCPAuditLogger", Mock())
    writes = []

    async def execute(query, params):
        sql = str(query)
        row = None
        if "FOR UPDATE" in sql:
            assert params["sid"] == server and params["revision"] == "a" * 40
            assert "scan_status = 'passed'" in sql and "status = 'approved'" in sql
            row = None if case == "scan" else (server,)
        elif "WHERE server_id = :sid OR" in sql and case == "shared":
            row = ("linked",)
        elif "INSERT INTO" in sql:
            writes.append((sql, params))
        return SimpleNamespace(fetchone=lambda: row)

    db = SimpleNamespace(execute=execute, commit=AsyncMock())
    if case != "ok":
        with pytest.raises(HTTPException) as exc:
            await register_tool(request, db)
        assert (
            exc.value.status_code
            == dict(agent=403, unset=503, changed=422, old_address=422, scan=422, shared=409)[case]
        )
        assert not writes
        return
    response = await register_tool(request, db)
    assert response.status_code == 201 and len(writes) == 3
    sql, tool = writes[0]
    assert ":server_id" in sql and tool["server_id"] == server
    assert tool["risk_level"] == "critical" and tool["status"] == "quarantined"
    db.commit.assert_awaited_once()


async def test_dedicated_server_skips_discovery(monkeypatch):
    from app.routers.tools import _run_tool_discovery

    server = uuid4()
    monkeypatch.setenv("CLEAN_PUBLICATION_SERVER_ID", str(server))
    db = AsyncMock()
    with pytest.raises(HTTPException) as exc:
        await _run_tool_discovery(server.hex, db, "admin")
    assert exc.value.status_code == 403
    db.execute.assert_not_called()


async def test_private_inventory_is_exact():
    from app.services.clean_probe import validate_inventory

    names = ["app", "sha256", "principal_assertion", "request_id"]
    schema = {"type": "object", "properties": {n: {"type": "string"} for n in names},
              "required": names}
    tool = {"name": "clean_publish", "inputSchema": schema}
    body = {"jsonrpc": "2.0", "id": 2, "result": {"tools": [tool]}}
    validate_inventory(body)
    for tools in ([], [tool, tool], [dict(tool, name="other")]):
        with pytest.raises(ValueError):
            validate_inventory(dict(body, result={"tools": tools}))
    with pytest.raises(ValueError):
        validate_inventory(dict(body, result={"tools": [tool], "nextCursor": "more"}))
    names.pop()
    with pytest.raises(ValueError):
        validate_inventory(body)


async def test_private_probe_scope(monkeypatch):
    from app.services import clean_probe
    from dark_factory import clean_transport

    server = str(uuid4())
    monkeypatch.setenv("CLEAN_PUBLICATION_SERVER_ID", server)
    monkeypatch.setenv("CLEAN_PUBLICATION_PORT", "9443")
    url = f"https://{clean_transport.CONTROL_NAME}:9443/mcp"
    monkeypatch.setattr(clean_transport, "control_endpoint", lambda *_: clean_transport.CONTROL_ADDRESS)
    for sid, target, pins in [(str(uuid4()), url, None), (server, url + "?extra", None),
                              (server, url, []), (server, url, ["other"])]:
        with pytest.raises(ValueError):
            clean_probe.client(sid, target, pins)
