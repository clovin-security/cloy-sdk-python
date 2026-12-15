"""R25-10 live finding (SDK-004): ApiKeysClient.validate_key sent the key as a
``?apiKey=`` query param, but POST /api/v1/keys/validate declares
``apiKey: str = Body(..., embed=True)`` — every call answered 422
(Unprocessable Content). The client must send ``{"apiKey": ...}`` in the JSON body.
"""
from __future__ import annotations

import httpx
import pytest

from cloy.api_keys import ApiKeysClient

pytestmark = [pytest.mark.unit]


def _client(seen: list) -> ApiKeysClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.url.query, request.content))
        return httpx.Response(200, json={"success": True, "data": {"valid": True}})

    client = ApiKeysClient(bearer_token="t" * 30, base_url="http://127.0.0.1:1")
    client._http = httpx.Client(base_url="http://127.0.0.1:1", transport=httpx.MockTransport(handler))
    return client


def test_validate_key_sends_api_key_in_body_not_query():
    seen: list = []
    result = _client(seen).validate_key("cloy_test_abc123")
    method, path, query, raw = seen[0]
    assert (method, path) == ("POST", "/api/v1/keys/validate")
    assert b"apiKey" not in query
    assert b'"apiKey"' in raw and b"cloy_test_abc123" in raw
    assert result == {"valid": True}
