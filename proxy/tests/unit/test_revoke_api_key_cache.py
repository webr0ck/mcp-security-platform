"""Revoking an API key must drop its auth cache entry, or it keeps working for 300 s."""
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException


def _request():
    return SimpleNamespace(state=SimpleNamespace(client_roles=["admin"], client_id="admin-1"))


@pytest.mark.unit
@pytest.mark.asyncio
async def test_revoke_flushes_key_and_role_cache():
    from app.routers.admin_grants import revoke_api_key

    pool = AsyncMock()
    pool.fetchrow.return_value = {"key_hash": "abc123", "client_id": "pi-x"}
    redis = AsyncMock()
    with patch("app.routers.admin_grants._get_db_pool", AsyncMock(return_value=pool)), \
         patch("app.core.redis_client.redis_pool", SimpleNamespace(client=redis)):
        out = await revoke_api_key("k1", _request())
    redis.delete.assert_awaited_once_with("api_key:abc123", "roles:pi-x")
    assert out == {"key_id": "k1", "status": "revoked", "cache_flushed": True}


@pytest.mark.unit
@pytest.mark.asyncio
async def test_revoke_reports_unflushed_cache():
    from app.routers.admin_grants import revoke_api_key

    pool = AsyncMock()
    pool.fetchrow.return_value = {"key_hash": "abc123", "client_id": "pi-x"}
    redis = AsyncMock()
    redis.delete.side_effect = ConnectionError("down")
    with patch("app.routers.admin_grants._get_db_pool", AsyncMock(return_value=pool)), \
         patch("app.core.redis_client.redis_pool", SimpleNamespace(client=redis)):
        out = await revoke_api_key("k1", _request())
    assert out["cache_flushed"] is False


@pytest.mark.unit
@pytest.mark.asyncio
async def test_revoke_unknown_key_404():
    from app.routers.admin_grants import revoke_api_key

    pool = AsyncMock()
    pool.fetchrow.return_value = None
    with patch("app.routers.admin_grants._get_db_pool", AsyncMock(return_value=pool)):
        with pytest.raises(HTTPException) as exc:
            await revoke_api_key("missing", _request())
    assert exc.value.status_code == 404
