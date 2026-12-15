"""G-11: the SDK can vault an MCP credential and run the gateway OAuth routes (they had no caller)."""
from __future__ import annotations

import json

import httpx
import pytest

from cloy.mcp import McpClient

pytestmark = [pytest.mark.unit]


def _client(seen: list) -> McpClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.content))
        return httpx.Response(200, json={"success": True, "data": {"id": "c1", "authorizeUrl": "https://idp.example/authorize"}})

    client = McpClient(bearer_token="t" * 30, base_url="http://127.0.0.1:1")
    client._http = httpx.Client(base_url="http://127.0.0.1:1", transport=httpx.MockTransport(handler))
    return client


def test_vault_credential_wire():
    seen: list = []
    _client(seen).vault_credential("conn-1", "gateway_key", "k" * 36, {"api_key": "s"}, ttl_seconds=3600)
    method, path, raw = seen[0]
    assert (method, path) == ("POST", "/api/v1/gateway/mcp/credentials")
    assert json.loads(raw) == {
        "connectionId": "conn-1",
        "principalKind": "gateway_key",
        "principalId": "k" * 36,
        "credentialFields": {"api_key": "s"},
        "ttlSeconds": 3600,
    }


def test_vault_credential_rejects_unknown_principal_kind():
    with pytest.raises(ValueError):
        _client([]).vault_credential("conn-1", "user", "x", {"api_key": "s"})


def test_list_and_revoke_credentials_paths():
    seen: list = []
    client = _client(seen)
    client.list_credentials()
    client.revoke_credential("cred-9")
    assert [(m, p) for m, p, _ in seen] == [
        ("GET", "/api/v1/gateway/mcp/credentials"),
        ("DELETE", "/api/v1/gateway/mcp/credentials/cred-9"),
    ]


def test_oauth_start_refresh_revoke_paths_and_body():
    seen: list = []
    client = _client(seen)
    out = client.start_oauth("conn-1", {"authorizeEndpoint": "https://a", "tokenEndpoint": "https://t", "clientId": "c", "redirectUri": "https://r", "scopes": ["x"]})
    client.refresh_oauth("conn-1")
    client.revoke_oauth("conn-1")
    assert out["authorizeUrl"].startswith("https://")
    assert [p for _, p, _ in seen] == [
        "/api/v1/gateway/mcp/oauth/authorize",
        "/api/v1/gateway/mcp/oauth/refresh",
        "/api/v1/gateway/mcp/oauth/revoke",
    ]
    assert json.loads(seen[0][2])["connectionId"] == "conn-1"
    assert json.loads(seen[1][2]) == {"connectionId": "conn-1"}


def test_existing_connection_routes_keep_their_prefix():
    seen: list = []
    _client(seen).list_connections()
    assert seen[0][1] == "/api/v1/integrations/mcp-servers"
