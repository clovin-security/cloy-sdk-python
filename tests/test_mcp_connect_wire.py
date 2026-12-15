"""R25-10 live finding (SDK-011): McpClient.connect sent {serverId, config, name?}
but McpServerConnectRequest requires {serverId, serverName, serverUrl,
credentials?, config?} — every connect answered 422. The client must send the
backend's wire names (JS SDK already does).
"""
from __future__ import annotations

import json

import httpx
import pytest

from cloy.mcp import McpClient

pytestmark = [pytest.mark.unit]


def _client(seen: list) -> McpClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.content))
        return httpx.Response(200, json={"success": True, "data": {"connectionId": "c1", "status": "connected"}})

    client = McpClient(bearer_token="t" * 30, base_url="http://127.0.0.1:1")
    client._http = httpx.Client(base_url="http://127.0.0.1:1", transport=httpx.MockTransport(handler))
    return client


def _json(raw: bytes) -> dict:
    return json.loads(raw)


def test_connect_sends_backend_required_fields():
    seen: list = []
    _client(seen).connect(
        server_id="git",
        server_name="Git",
        server_url="npx:-y,@modelcontextprotocol/server-git",
        config={"timeout": 30},
    )
    method, path, raw = seen[0]
    body = _json(raw)
    assert (method, path) == ("POST", "/api/v1/integrations/mcp-servers")
    assert body == {
        "serverId": "git",
        "serverName": "Git",
        "serverUrl": "npx:-y,@modelcontextprotocol/server-git",
        "config": {"timeout": 30},
    }
    assert "name" not in body


def test_connect_includes_credentials_when_given():
    seen: list = []
    _client(seen).connect(
        server_id="github",
        server_name="GitHub",
        server_url="https://api.githubcopilot.com/mcp",
        credentials={"token": "x"},
    )
    body = _json(seen[0][2])
    assert body["credentials"] == {"token": "x"}
    assert "config" not in body
