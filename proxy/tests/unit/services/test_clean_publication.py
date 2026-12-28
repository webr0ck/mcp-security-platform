"""Exercise the proxy guard and the optional Dark Factory adapter together."""

import json
import secrets
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from app.services.clean_publication import Binding, dispatch

pytestmark = [pytest.mark.unit, pytest.mark.asyncio]


def context():
    args = {"app": "school", "sha256": "a" * 64}
    params = {"name": "clean_publish", "arguments": args}
    return SimpleNamespace(
        principal_id="agent:step-ca:df-clean-publisher",
        principal_type="agent",
        client_id="df-clean-publisher",
        tool_id="tool",
        tool_server_id="server",
        tool_name="clean_publish",
        function_name="clean_publish",
        tool_status="active",
        tool_risk_level="critical",
        tool_record={},
        tainted=False,
        taint_server_trust_tier=2,
        is_testing=False,
        params=args,
        json_rpc_request={"id": 1, "method": "tools/call", "params": params},
    )


def build(ctx):
    return Binding(
        "tool",
        "server",
        ctx.principal_id,
        AsyncMock(),
        Mock(),
        secrets.token_bytes(32),
        AsyncMock(),
    )


async def test_denied_without_direct_binding():
    ctx = context()
    binding = build(ctx)
    for method, bound in [(None, binding), ("api_key", binding), ("mtls", None)]:
        audit = AsyncMock()
        with pytest.raises(PermissionError):
            await dispatch(ctx, method, bound, audit)
        audit.assert_awaited_once_with("deny", "publication_binding_required")
    binding.resolve.assert_not_awaited()


@pytest.mark.parametrize(
    "change",
    [
        {"tool_name": "alias"},
        {"function_name": "alias"},
        {"tool_id": "other"},
        {"tool_server_id": ""},
        {"principal_id": "agent:step-ca:other"},
        {"is_testing": True},
        {"tainted": True},
        {"tainted": None},
        {"taint_server_trust_tier": None},
        {"tool_risk_level": "low"},
        {"tool_status": "quarantined"},
        {"params": dict(context().params, lease="extra")},
    ],
)
async def test_invalid_context(change):
    ctx = context()
    binding = build(ctx)
    vars(ctx).update(change)
    with pytest.raises(PermissionError):
        await dispatch(ctx, "mtls", binding, AsyncMock())
    binding.resolve.assert_not_awaited()
    binding.forward.assert_not_awaited()


@pytest.mark.parametrize("mode", ["ok", "timeout", "audit", "mismatch", "revoked"])
async def test_adapter(mode):
    platform = pytest.importorskip("dark_factory.clean_platform")
    from dark_factory.credentials.leases import LeaseClaims
    from dark_factory.identity import CLEAN_AUDIENCE, PrincipalAssertionVerifier

    ctx = context()
    binding = build(ctx)
    now = int(time.time())
    principal = platform.Principal("school", "ops", "task", "devops", 1, lease="test-lease")
    decision = platform.Assignment(
        ctx.principal_id, principal, "school", "a" * 64, "clean.publish", now, now + 45
    )
    binding.resolve.side_effect = [decision, None if mode == "revoked" else decision]
    binding.leases.reserve_publication.return_value = True
    binding.leases.verify.return_value = LeaseClaims(
        {
            "sub": "spiffe://darkfabric.home.arpa/agent/ops",
            "task_id": "task",
            "clean_approval": dict(
                approval_id="0" * 26, request_id=None, expires=now + 45,
                params=dict(ctx.params, project="school", principal_id=ctx.principal_id,
                            review_sha256="a" * 64, manifest_sha256="b" * 64,
                            placement_sha256="e" * 64, previous=None,
                            policy_sha256="c" * 64),
            ),
            "project_id": "school",
            "identity_epoch": 1,
            "allowed_tool_classes": ["clean.publish"],
        }
    )
    audit = AsyncMock(return_value="audit-id")
    receipt = dict(ctx.params, status="unchanged")

    async def forward(name, private):
        assert audit.await_count == 1
        assert name == "clean_publish"
        proof = PrincipalAssertionVerifier(binding.key, audience=CLEAN_AUDIENCE).verify(
            private["principal_assertion"],
            request_id=private["request_id"],
            tool="clean.publish",
            release=ctx.params,
        )
        assert proof.principal == principal
        if mode == "timeout":
            raise TimeoutError("private detail")
        return dict(receipt, app="other") if mode == "mismatch" else receipt

    binding.forward.side_effect = forward
    if mode == "audit":
        audit.return_value = ""
    if mode in ("audit", "revoked"):
        with pytest.raises(PermissionError):
            await dispatch(ctx, "mtls", binding, audit)
        binding.forward.assert_not_awaited()
        binding.leases.reserve_publication.assert_not_called()
    elif mode == "ok":
        response = await dispatch(ctx, "mtls", binding, audit)
        assert json.loads(response["result"]["content"][0]["text"]) == receipt
        binding.forward.assert_awaited_once()
    else:
        with pytest.raises(RuntimeError, match="outcome unknown"):
            await dispatch(ctx, "mtls", binding, audit)
        binding.forward.assert_awaited_once()
    assert "test-lease" not in str(audit.await_args_list)


@pytest.mark.parametrize("direct", [True, False])
async def test_only_direct_call_receives_platform_dependencies(monkeypatch, direct):
    from app.routers.mcp_server import _invoke_registry_tool
    from app.services import invocation

    ctx = context()
    binding = build(ctx)
    request = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(clean_publication=binding)),
        state=SimpleNamespace(
            auth_method="mtls", principal_type="agent", principal_id=ctx.principal_id
        ),
        headers={},
        client=None,
    )
    invoke = AsyncMock()
    monkeypatch.setattr(invocation, "invoke_tool", invoke)
    await _invoke_registry_tool(
        {},
        ctx.json_rpc_request,
        ctx.client_id,
        ["agent"],
        request,
        "test",
        direct_publication=direct,
    )
    invoke.assert_awaited_once()
    values = invoke.await_args.kwargs
    assert values["publication_binding"] is (binding if direct else None)
    assert values["publication_auth"] == ("mtls" if direct else None)
