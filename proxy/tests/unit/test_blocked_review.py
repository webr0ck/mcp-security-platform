"""A blocked submission can be returned for changes but never approved here."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from fastapi import HTTPException

from app.routers import portal


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["scan_blocked", "scan_pending", "changes_requested", "awaiting_review"])
async def test_review_controls(state):
    sid = str(uuid4())
    row = SimpleNamespace(
        server_id=sid, submission_status=state, scan_status="blocked" if state == "scan_blocked" else None,
        name="test", owner_sub="submitter", data_categories=[], scan_report=[], review_notes=None,
        upstream_idp_config={}, github_repo_url="https://github.com/example/repo", sbom_components=[],
        service_name=None, description=None, upstream_url=None, requested_upstream_url=None,
        injection_mode="none", has_write_ops=True, has_cyclonedx=False,
    )
    req = SimpleNamespace(state=SimpleNamespace(client_roles=["security_reviewer"]))
    results = [MagicMock(), MagicMock()]
    results[0].fetchall.return_value = [row]
    results[1].fetchall.return_value = []
    with patch("app.core.database.AsyncSessionLocal") as db:
        db.return_value.__aenter__.return_value.execute = AsyncMock(side_effect=results)
        response = await portal.fragment_admin_submissions(req)
    html = response.body.decode()
    assert row.github_repo_url in html
    if state in {"scan_blocked", "awaiting_review"}:
        assert f'id="notes-{sid}"' in html
    assert ('data-a1="request-changes"' in html) == (state in {"scan_blocked", "awaiting_review"})
    assert ('data-a1="approve"' in html) == (state == "awaiting_review")
    assert ('data-a1="reject"' in html) == (state == "awaiting_review")


@pytest.mark.asyncio
async def test_queue_requires_reviewer():
    with pytest.raises(HTTPException) as exc:
        await portal.fragment_admin_submissions(SimpleNamespace(state=SimpleNamespace(client_roles=[])))
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_owner_view_keeps_authenticated_identity():
    req = SimpleNamespace(
        state=SimpleNamespace(client_roles=["admin"], client_id="owner-test"),
        query_params={"view": "owner", "owner": "other-user"},
    )
    with patch.object(portal, "_build_admin_shell", new_callable=AsyncMock) as admin:
        result = await portal.portal_shell(req)
        assert b"/portal/fragments/my-access" in result.body
        assert b"owner-test" in result.body and b"other-user" not in result.body
        admin.assert_not_awaited()
        req.query_params = {}
        admin.return_value = "Admin"
        await portal.portal_shell(req)
        admin.assert_awaited_once_with("owner-test", ["admin"], initial_tab="servers")


@pytest.mark.asyncio
async def test_owner_view_requires_portal_access():
    req = SimpleNamespace(state=SimpleNamespace(client_roles=[]), query_params={"view": "owner"})
    with pytest.raises(HTTPException) as exc:
        await portal.portal_shell(req)
    assert exc.value.status_code == 403
