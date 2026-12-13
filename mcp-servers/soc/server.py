"""One tool per deployment behind MCP Security Platform."""

import asyncio
import ipaddress
import os
import ssl
import time
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from gateway_auth import GatewayAuth
from mcphub_sdk import PlatformMCPServer, identity
from mcp.types import ToolAnnotations

from soc_feed import MAX_BYTES, WAZUH_LIMIT, decode, validate

TOOLS = {"wazuh": "soc_wazuh_alerts", "zabbix": "soc_zabbix_problems"}


async def read_front(source: str) -> dict:
    front = ipaddress.IPv4Address(os.environ["SOC_FRONT_IP"])
    token = Path(f"/run/secrets/{source}_front_token").read_text().strip()
    if not token:
        raise ValueError("missing credential")
    async with httpx.AsyncClient(
        proxy=f"http://{source}-relay:3128",
        trust_env=False,
        verify=ssl.create_default_context(cafile="/tls/ca.crt"),
        timeout=8,
    ) as client:
        async with client.stream(
            "POST",
            f"https://{front}:9443/soc",
            headers={"Authorization": f"Bearer {token}", "Accept-Encoding": "identity"},
            content=b"",
        ) as r:
            if r.status_code != 200:
                raise ValueError("source unavailable")
            body = bytearray()
            async for chunk in r.aiter_raw():
                body.extend(chunk)
                if len(body) > MAX_BYTES:
                    raise ValueError("oversized response")
            return decode(body)


def profile(source: str) -> PlatformMCPServer:
    name = TOOLS[source]
    server = PlatformMCPServer(source, require_proxy=False)
    server.mcp.settings.json_response = True
    description = (
        f"Wazuh alerts level 7+ in the last 15 minutes, up to {WAZUH_LIMIT}. Check partial."
        if source == "wazuh"
        else "Zabbix problems started in the last 24h severity 2+ including recent recoveries, up to 50. Check recovered_at and partial."
    )

    @server.tool(
        name=name,
        description=description,
        annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True),
    )
    async def snapshot() -> dict[str, Any]:
        if identity().sub.strip() in {"", "anonymous"}:
            raise PermissionError("platform identity required")
        try:
            data = await asyncio.wait_for(read_front(source), timeout=10)
            return validate(source, data, int(time.time()))
        except Exception:
            raise RuntimeError("SOC feed unavailable") from None

    # FastMCP otherwise discards unknown arguments on zero-argument functions.
    tool = server.mcp._tool_manager.get_tool(name)
    tool.parameters["additionalProperties"] = False
    model = tool.fn_metadata.arg_model
    model.model_config["extra"] = "forbid"
    model.model_rebuild(force=True)
    return server


if __name__ == "__main__":
    app = GatewayAuth(profile(os.environ["SOC_SOURCE"]).app())
    if app.expected == b"Bearer ":
        raise RuntimeError("empty service credential")
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8443,
        ssl_certfile="/tls/server.crt",
        ssl_keyfile="/tls/server.key",
    )
