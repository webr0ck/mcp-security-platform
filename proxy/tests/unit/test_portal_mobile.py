from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from app.core import database
from app.routers import portal

pytestmark = [pytest.mark.unit, pytest.mark.asyncio]


async def test_registry_actions_use_escaped_identity_and_exact_status(monkeypatch):
    server = SimpleNamespace(
        server_id="demo-1",
        name='demo "<&>',
        status="suspended",
        owner_sub="owner",
        upstream_url="https://example.test",
        updated_at=None,
        injection_mode="service",
        maintainers=[],
        debug_mode=False,
        is_self_hosted=False,
        has_write_ops=True,
        public_to_authenticated=False,
    )
    session = MagicMock()
    session.execute = AsyncMock(
        side_effect=[
            SimpleNamespace(fetchall=lambda: [server]),
            SimpleNamespace(fetchall=lambda: []),
        ]
    )
    factory = MagicMock()
    factory.return_value.__aenter__.return_value = session
    monkeypatch.setattr(database, "AsyncSessionLocal", factory)
    request = SimpleNamespace(state=SimpleNamespace(client_roles=["admin"]))
    html = (await portal.fragment_admin_servers(request)).body.decode()
    assert 'data-status="suspended" data-server-id="demo-1"' in html
    assert 'aria-label="More actions for demo &quot;&lt;&amp;&gt;"' in html
    assert 'aria-controls="srv-dd-demo-1"' in html
    assert 'data-act="adminManageServerTools" data-a0="demo-1"' in html
    assert server.name not in html


@pytest.mark.parametrize("role", ["agent", "auditor"])
async def test_profile_button_does_not_expose_registry(role):
    shell = portal._build_agent_shell("demo", [role])
    assert 'hx-get="/portal/fragments/profile"' in shell
    assert "loadAdminTab" not in shell
    with pytest.raises(HTTPException) as denied:
        await portal.fragment_admin_servers(
            SimpleNamespace(state=SimpleNamespace(client_roles=[role]))
        )
    assert denied.value.status_code == 403
