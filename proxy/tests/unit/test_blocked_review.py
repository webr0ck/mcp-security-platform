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
        admin.return_value = "Owner tab"
        await portal.portal_shell(req)
        admin.assert_awaited_once_with("owner-test", ["admin"], initial_tab="my-submissions")
        admin.reset_mock()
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


@pytest.mark.asyncio
async def test_submission_navigation():
    req = SimpleNamespace(state=SimpleNamespace(client_roles=["admin"], client_id="owner"), query_params={})
    with patch("app.core.database.AsyncSessionLocal") as db:
        db.return_value.__aenter__.return_value.execute = AsyncMock(return_value=MagicMock())
        admin = await portal.portal_shell(req)
        assert b'id="adm-tabs-bar"' in admin.body
        owner = await portal.my_submissions_page(req)
        direct = await portal.portal_admin_tab("my-submissions", req)
        assert direct.body == owner.body
        assert b'data-initial-tab="my-submissions"' in owner.body
        assert b'hx-get="/portal/fragments/admin/my-submissions"' in owner.body
        assert b'class="adm-sidebar"' in owner.body
        assert b'id="portal-body"' not in owner.body
        assert portal._panel_group("my-submissions")["id"] == "servers"
        req.query_params["view"] = "submissions"
        result = await portal.fragment_my_access(req)
        assert b'id="ss-panel-submit" class="ss-panel"' in result.body
        assert b'id="ss-panel-home" class="ss-panel u4"' in result.body
        req.query_params.clear()
        default = await portal.fragment_my_access(req)
        assert b'id="ss-panel-home" class="ss-panel"' in default.body
        assert b'id="ss-panel-submit" class="ss-panel u4"' in default.body
    req.state.client_roles = []
    with pytest.raises(HTTPException) as exc:
        await portal.my_submissions_page(req)
    assert exc.value.status_code == 403


@pytest.mark.parametrize("state", ["changes_requested", "scan_blocked", "scan_pending", "awaiting_review", "draft", None])
def test_submission_link(state):
    req = SimpleNamespace(state=SimpleNamespace(client_id="owner"))
    row = SimpleNamespace(submission_status=state, owner_sub="owner")
    link = portal._submission_link(row, req)
    assert ("Edit submission" in link) == (state == "changes_requested")
    assert bool(link) == (state not in (None, "draft"))
    row.owner_sub = "other"
    assert "Edit submission" not in portal._submission_link(row, req)


@pytest.mark.asyncio
async def test_returned_submission_is_editable_without_granted_tools():
    sid = str(uuid4())
    req = SimpleNamespace(state=SimpleNamespace(client_roles=["admin"], client_id="owner"), query_params={"view": "submissions"})
    record = dict(server_id=sid, name="example", submission_status="changes_requested",
                  github_repo_url="https://github.com/example/repo", review_notes="Correct source")
    tools, mine = MagicMock(), MagicMock()
    tools.fetchall.return_value = []
    mine.fetchall.return_value = [SimpleNamespace(_mapping=record)]
    with patch("app.core.database.AsyncSessionLocal") as db:
        execute = AsyncMock(side_effect=[tools, mine])
        db.return_value.__aenter__.return_value.execute = execute
        result = await portal.fragment_my_access(req)
        assert execute.await_args.args[1]["cid"] == "owner"
        assert f'id="editrepo-{sid}"'.encode() in result.body
        assert b"Save &amp; resubmit for review" in result.body


@pytest.mark.asyncio
async def test_registry_routes_owner_to_edit():
    sid = str(uuid4())
    req = SimpleNamespace(state=SimpleNamespace(client_roles=["admin"], client_id="owner"))
    row = MagicMock(server_id=sid, owner_sub="owner", submission_status="changes_requested",
                    status="pending", injection_mode="none", upstream_url=None, maintainers=[],
                    connection_failure_count=0, debug_mode=False, public_to_authenticated=False,
                    verification_report=None, github_repo_url=None, updated_at=None)
    row.name = "example"
    servers, tools = MagicMock(), MagicMock()
    servers.fetchall.return_value = [row]
    tools.fetchall.return_value = []
    with patch("app.core.database.AsyncSessionLocal") as db:
        db.return_value.__aenter__.return_value.execute = AsyncMock(side_effect=[servers, tools])
        result = await portal.fragment_admin_servers(req)
        assert b"Edit submission" in result.body
        assert b"adminApproveSrv" not in result.body
        assert b"awaiting approval" not in result.body


@pytest.mark.asyncio
async def test_admin_owner_panel_filters_by_session_and_keeps_navigation():
    sid = str(uuid4())
    req = SimpleNamespace(state=SimpleNamespace(client_roles=["admin"], client_id="owner"),
                          query_params={"owner": "other"})
    record = dict(server_id=sid, name="sample", submission_status="changes_requested")
    mine = MagicMock()
    mine.fetchall.return_value = [SimpleNamespace(_mapping=record)]
    with patch("app.core.database.AsyncSessionLocal") as db:
        execute = AsyncMock(return_value=mine)
        db.return_value.__aenter__.return_value.execute = execute
        result = await portal.fragment_admin_my_submissions(req)
        sql, params = execute.await_args.args
        assert "WHERE owner_sub = :cid" in str(sql)
        assert params == {"cid": "owner"}
        assert f'id="editrepo-{sid}"'.encode() in result.body
        assert b"ss-tabs-bar" not in result.body
        assert b"portal-body" not in result.body
        mine.fetchall.return_value = []
        assert b"No submissions yet" in (await portal.fragment_admin_my_submissions(req)).body
        req.state.client_roles = ["security_reviewer"]
        with pytest.raises(HTTPException) as exc:
            await portal.fragment_admin_my_submissions(req)
        assert exc.value.status_code == 403
        assert execute.await_count == 2
