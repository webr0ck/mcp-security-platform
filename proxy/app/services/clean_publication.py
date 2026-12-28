"""Exclusive dispatch for a reviewed publication via a private platform adapter."""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.services.taint_floor import binary_integrity

NAME = "clean_publish"
Audit = Callable[[str, str], Awaitable[str]]


@dataclass(frozen=True)
class Identity:
    principal_id: str
    principal_type: str = "agent"
    auth_method: str = "mtls"


@dataclass(frozen=True)
class Binding:
    tool_id: str
    server_id: str
    principal_id: str
    resolve: Any = field(repr=False)
    leases: Any = field(repr=False)
    key: bytes = field(repr=False)
    forward: Any = field(repr=False)


def bind_private_control(
    app: Any,
    *,
    tool_id: str,
    server_id: str,
    ca_id: str,
    host: str,
    port: int,
    directory: Path,
    store: Any,
    lookup: Any,
    leases: Any,
) -> None:
    """Configure one immutable publication binding during trusted worker startup."""
    from dark_factory.clean_platform import assignment_resolver
    from dark_factory.clean_transport import PrivateControl

    if getattr(app.state, "clean_publication", None) is not None:
        raise RuntimeError("publication already configured")
    if not (tool_id and server_id and re.fullmatch(r"[A-Za-z0-9_.-]+", ca_id)):
        raise ValueError("missing pinned registry identity")
    key = (directory / "publication.key").read_bytes()
    if len(key) < 32:
        raise ValueError("invalid publication key")
    transport = PrivateControl(
        host, port, directory / "proxy.crt", directory / "proxy.key", directory / "server.crt"
    )
    app.state.clean_publication = Binding(
        tool_id,
        server_id,
        f"agent:{ca_id}:df-clean-publisher",
        assignment_resolver(store, lookup),
        leases,
        key,
        transport,
    )


async def dispatch(
    ctx: Any, method: str | None, binding: Binding | None, audit: Audit
) -> dict[str, Any]:
    """Never pass the private call through generic forwarding or retries."""
    rpc = ctx.json_rpc_request
    args = ctx.params
    if not (
        isinstance(binding, Binding)
        and method == "mtls"
        and ctx.principal_type == "agent"
        and ctx.principal_id == binding.principal_id
        and re.fullmatch(r"agent:[A-Za-z0-9_.-]+:df-clean-publisher", ctx.principal_id)
        and ctx.client_id == "df-clean-publisher"
        and not ctx.is_testing
        and ctx.tainted is False
        and binary_integrity(ctx.taint_server_trust_tier) == 1
        and ctx.tool_status == "active"
        and ctx.tool_risk_level == "critical"
        and ctx.tool_server_id
        and ctx.tool_server_id == binding.server_id
        and ctx.tool_id
        and str(ctx.tool_id) == binding.tool_id
        and ctx.tool_name == ctx.function_name == NAME
        and rpc.get("id") is not None
        and rpc.get("method") == "tools/call"
        and set(rpc.get("params", {})) == {"name", "arguments"}
        and isinstance(args, dict)
        and set(args) == {"app", "sha256"}
        and all(isinstance(v, str) for v in args.values())
        and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", args["app"])
        and re.fullmatch(r"[0-9a-f]{64}", args["sha256"])
    ):
        await audit("deny", "publication_binding_required")
        raise PermissionError("publication denied")

    assert binding is not None
    release = dict(args)
    marker = "clean.publish:" + release["sha256"]
    submitted = False

    async def authorize(request_id: str) -> None:
        if not await audit("allow", marker + ":authorized:" + request_id):
            raise PermissionError("audit unavailable")

    async def forward(name: str, private: dict[str, Any]) -> Any:
        nonlocal submitted
        if submitted:
            raise PermissionError("duplicate submission")
        submitted = True
        return await binding.forward(name, private)

    try:
        from dark_factory.clean_platform import publish

        result = await publish(
            Identity(ctx.principal_id),
            release,
            resolve=binding.resolve,
            leases=binding.leases,
            key=binding.key,
            authorize=authorize,
            forward=forward,
        )
        if not submitted or result not in [
            dict(release, status=status) for status in ("published", "unchanged")
        ]:
            raise ValueError("unexpected receipt")
    except Exception:
        if submitted:
            await audit("error", marker + ":outcome_unknown")
            raise RuntimeError(
                "publication outcome unknown, reconcile before resubmission"
            ) from None
        await audit("deny", marker + ":not_submitted")
        raise PermissionError("publication denied") from None

    event = await audit("allow", marker + ":" + result["status"])
    return {
        "jsonrpc": "2.0",
        "id": rpc["id"],
        "result": {"content": [{"type": "text", "text": json.dumps(result)}]},
        "meta": {
            "audit_id": event,
            "server_id": ctx.tool_server_id,
            "trust_tier": ctx.taint_server_trust_tier,
            "sensitivity_label": ctx.tool_record.get("sensitivity_label"),
        },
    }
