"""Modular entitlement helpers for SDK / sensor clients."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from cloy.entitlements import (
    ENTITLEMENT_MODULES,
    extract_missing_module,
    format_entitlement_http_error,
    format_monitor_only_message,
    normalize_entitlement_module,
    sanitize_entitlement_detail,
)
from cloy.gateway.clientGateway import ClientGateway, GatewayApiError
from cloy.rasp import RaspApiError, RaspRegisterRequest, RaspSensorClient


def test_entitlement_modules_ssot() -> None:
    assert ENTITLEMENT_MODULES == ("gateway", "genai_session_dlp", "rasp")


def test_normalize_maps_asvm_rasp_and_gateway_text() -> None:
    assert normalize_entitlement_module("asvm_rasp") == "rasp"
    assert normalize_entitlement_module("gateway") == "gateway"
    assert (
        normalize_entitlement_module("Gateway feature not enabled for this tenant")
        == "gateway"
    )
    assert normalize_entitlement_module("genai_session_dlp") == "genai_session_dlp"


def test_extract_missing_module_from_structured_detail() -> None:
    assert (
        extract_missing_module(
            {
                "detail": {
                    "error": "feature_not_available",
                    "flag_key": "asvm_rasp",
                }
            }
        )
        == "rasp"
    )


def test_sanitize_strips_secrets_and_tenant() -> None:
    cleaned = sanitize_entitlement_detail(
        "denied Bearer eyJhbGciOi.secret tenant_id=abc-123"
    )
    assert "eyJhbGciOi" not in cleaned
    assert "tenant_id=[redacted]" in cleaned
    assert "[redacted]" in cleaned


def test_monitor_only_message() -> None:
    msg = format_monitor_only_message()
    assert "genai_session_dlp" in msg
    assert "monitor-only" in msg


def test_format_http_error_names_gateway() -> None:
    message, missing = format_entitlement_http_error(
        403,
        "Registration",
        {"detail": "Gateway feature not enabled for this tenant"},
    )
    assert missing == "gateway"
    assert "Missing module: gateway" in message


@pytest.mark.asyncio
async def test_gateway_403_surfaces_gateway_module() -> None:
    gw = ClientGateway(base_url="https://api.example.test", token="jwt-user")
    gw._sessionId = "sess-1"
    gw._clientToken = "client-token"
    mock_resp = MagicMock()
    mock_resp.is_success = False
    mock_resp.status_code = 403
    mock_resp.json.return_value = {
        "detail": "Gateway feature not enabled for this tenant"
    }
    mock_resp.text = ""
    client = AsyncMock()
    client.get = AsyncMock(return_value=mock_resp)
    client.is_closed = False
    gw._client = client

    with pytest.raises(GatewayApiError) as exc_info:
        await gw.getPolicy()
    assert exc_info.value.status_code == 403
    assert exc_info.value.missing_module == "gateway"
    assert "Missing module: gateway" in str(exc_info.value)


@pytest.mark.asyncio
async def test_entitled_false_stays_monitor_only() -> None:
    gw = ClientGateway(base_url="https://api.example.test", token="jwt-user")
    assert gw.isEntitled() is False
    assert gw.enforcement_label() == "monitor"
    gw._applyEntitled({"entitled": False})
    assert gw.isEntitled() is False
    assert gw.enforcement_label() == "monitor"


def test_rasp_register_omits_tenant_id() -> None:
    captured: dict = {}

    class _FakeResp:
        status_code = 200
        content = b"{}"

        def json(self):
            return {"agent_token": "tok"}

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def request(self, method, url, headers=None, json=None, params=None):
            captured["json"] = json
            return _FakeResp()

    import cloy.rasp as rasp_mod

    original = rasp_mod.httpx.Client
    rasp_mod.httpx.Client = _FakeClient  # type: ignore[misc,assignment]
    try:
        client = RaspSensorClient(bearer_token="jwt")
        client.register(
            RaspRegisterRequest(
                agent_id="a1",
                application="app",
                language="python",
                tenant_id="should-never-send",
                metadata={"tenant_id": "meta-evil", "hostname": "h"},
            )
        )
    finally:
        rasp_mod.httpx.Client = original  # type: ignore[misc,assignment]

    assert "tenant_id" not in captured["json"]
    assert "tenant_id" not in captured["json"].get("metadata", {})


def test_rasp_api_error_missing_module() -> None:
    err = RaspApiError("Missing module: rasp", status_code=403, missing_module="rasp")
    assert err.missing_module == "rasp"
    assert err.status_code == 403
