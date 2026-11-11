"""Focused ClientGateway ↔ backend contract tests.

Covers JWT auth (not client_token swap), session_id requirement, entitled
fail-closed, and HTTP status mapping for 401/403/422.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from cloy.gateway.clientGateway import ClientGateway, GatewayApiError


@pytest.mark.asyncio
async def test_register_keeps_jwt_and_stores_client_token() -> None:
    gw = ClientGateway(base_url="https://api.example.test", token="jwt-user")
    mockResp = MagicMock()
    mockResp.is_success = True
    mockResp.status_code = 200
    mockResp.json.return_value = {
        "session_id": "sess-1",
        "client_token": "opaque-client-token",
        "entitled": True,
    }
    client = AsyncMock()
    client.post = AsyncMock(return_value=mockResp)
    client.is_closed = False
    gw._client = client

    data = await gw.register(platform="sdk_python", version="1.0.0")

    assert data["session_id"] == "sess-1"
    assert gw._token == "jwt-user"
    assert gw._clientToken == "opaque-client-token"
    assert gw._sessionId == "sess-1"
    assert gw.isEntitled() is True
    assert gw._policyCache is None
    headers = client.post.call_args.kwargs["headers"]
    assert headers["Authorization"] == "Bearer jwt-user"


@pytest.mark.asyncio
async def test_get_policy_requires_session_id() -> None:
    gw = ClientGateway(base_url="https://api.example.test", token="jwt-user")
    with pytest.raises(GatewayApiError) as excInfo:
        await gw.getPolicy()
    assert excInfo.value.status_code == 422


@pytest.mark.asyncio
async def test_get_policy_maps_403_feature_flag() -> None:
    gw = ClientGateway(base_url="https://api.example.test", token="jwt-user")
    gw._sessionId = "sess-1"
    gw._clientToken = "client-token"
    mockResp = MagicMock()
    mockResp.is_success = False
    mockResp.status_code = 403
    mockResp.json.return_value = {
        "detail": {
            "error": "feature_not_available",
            "flag_key": "gateway",
            "message": "Feature disabled",
        }
    }
    mockResp.text = ""
    client = AsyncMock()
    client.get = AsyncMock(return_value=mockResp)
    client.is_closed = False
    gw._client = client

    with pytest.raises(GatewayApiError) as excInfo:
        await gw.getPolicy()
    assert excInfo.value.status_code == 403
    assert excInfo.value.missing_module == "gateway"
    assert "Missing module: gateway" in str(excInfo.value)


@pytest.mark.asyncio
async def test_upload_events_includes_session_id_query() -> None:
    gw = ClientGateway(base_url="https://api.example.test", token="jwt-user")
    gw._sessionId = "sess-1"
    gw._clientToken = "client-token"
    mockResp = MagicMock()
    mockResp.is_success = True
    mockResp.status_code = 200
    mockResp.json.return_value = {"accepted": 1, "emitted": 0, "entitled": False}
    client = AsyncMock()
    client.post = AsyncMock(return_value=mockResp)
    client.is_closed = False
    gw._client = client

    result = await gw.uploadEvents([{"event_type": "input_check", "decision": "warn"}])

    assert result["accepted"] == 1
    assert gw.isEntitled() is False
    assert client.post.call_args.kwargs["params"] == {"session_id": "sess-1"}
    assert client.post.call_args.kwargs["headers"]["Authorization"] == "Bearer jwt-user"


def test_entitled_fail_closed_default() -> None:
    gw = ClientGateway(base_url="https://api.example.test", token="jwt-user")
    assert gw.isEntitled() is False
    gw._applyEntitled({})
    assert gw.isEntitled() is False
    gw._applyEntitled({"entitled": True})
    assert gw.isEntitled() is True


def test_gateway_key_uses_proxy_key_not_client_token() -> None:
    gw = ClientGateway(
        base_url="https://api.example.test",
        token="jwt-user",
        proxy_api_key="proxy-env-key",
    )
    gw._clientToken = "opaque-client-token"
    headers = gw._gatewayKeyHeaders()
    assert headers["Cloy-Gateway-Key"] == "proxy-env-key"
    assert "Authorization" not in headers


@pytest.mark.asyncio
async def test_heartbeat_maps_404() -> None:
    gw = ClientGateway(base_url="https://api.example.test", token="jwt-user")
    gw._sessionId = "sess-missing"
    gw._clientToken = "client-token"
    mockResp = MagicMock()
    mockResp.is_success = False
    mockResp.status_code = 404
    mockResp.json.return_value = {"detail": "Client session not found"}
    mockResp.text = ""
    client = AsyncMock()
    client.post = AsyncMock(return_value=mockResp)
    client.is_closed = False
    gw._client = client

    with pytest.raises(GatewayApiError) as excInfo:
        await gw.heartbeat()
    assert excInfo.value.status_code == 404
    assert "Not found" in str(excInfo.value)
