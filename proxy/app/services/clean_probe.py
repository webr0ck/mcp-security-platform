"""Read-only MCP checks for the pinned publication endpoint."""

import os
from pathlib import Path
from uuid import UUID

import httpx


def dedicated(server_id: str) -> bool:
    configured = os.getenv("CLEAN_PUBLICATION_SERVER_ID")
    if not configured:
        return False
    try:
        return UUID(str(server_id)) == UUID(configured)
    except ValueError:
        return False


def client(server_id: str, url: str, pins=None) -> httpx.AsyncClient:
    from dark_factory.clean_transport import CONTROL_NAME, PrivateControl, control_endpoint

    if (not dedicated(server_id) or os.getenv("CLEAN_PUBLICATION_PORT") != "9443"
            or url != f"https://{CONTROL_NAME}:9443/mcp"):
        raise ValueError("unexpected publication endpoint")
    address = control_endpoint(CONTROL_NAME, 9443)
    if pins is not None and set(pins) != {address}:
        raise ValueError("publication address changed")
    base = Path(os.environ["CLEAN_PUBLICATION_TLS_DIR"])
    control = PrivateControl(
        CONTROL_NAME, 9443, base / "proxy.crt", base / "proxy.key", base / "server.crt"
    )

    async def pin(request: httpx.Request) -> None:
        target = str(request.url)
        if (request.method, target) not in {
            ("POST", url), ("GET", url.removesuffix("/mcp") + "/health")
        }:
            raise ValueError("unexpected verification request")
        request.url = request.url.copy_with(host=address)
        request.headers["Host"] = f"{CONTROL_NAME}:9443"
        request.extensions["sni_hostname"] = CONTROL_NAME

    return httpx.AsyncClient(verify=control.context, trust_env=False, follow_redirects=False,
                             event_hooks={"request": [pin]})


def validate_inventory(data: dict) -> None:
    result = data["result"]
    if data.get("jsonrpc") != "2.0" or data.get("id") != 2 or "error" in data or "nextCursor" in result:
        raise ValueError("unexpected publication inventory response")
    tool, = result["tools"]
    schema = tool["inputSchema"]
    fields = {"app", "sha256", "request_id", "principal_assertion"}
    if (tool["name"] != "clean_publish" or schema["type"] != "object"
            or set(schema["required"]) != fields or set(schema["properties"]) != fields
            or any(v["type"] != "string" for v in schema["properties"].values())):
        raise ValueError("unexpected private publication schema")
