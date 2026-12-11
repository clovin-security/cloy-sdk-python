"""Live finding 2026-12-10 (INT-236): FindingRoutesClient.create_route sent destination / destinationConfig / filters, the backend model needs
destination_type / destination_config / conditions, so every create answered 422 'destination_type Field required'. The client now sends the
backend's wire names."""
from __future__ import annotations

import httpx
import pytest

from cloy.finding_routes import FindingRoutesClient

pytestmark = [pytest.mark.unit]


def _client(seen: list):
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.content))
        return httpx.Response(200, json={"success": True, "data": {"id": "r1"}})

    client = FindingRoutesClient(bearer_token="t" * 30, base_url="http://127.0.0.1:1")
    client._http = httpx.Client(base_url="http://127.0.0.1:1", transport=httpx.MockTransport(handler))
    return client


def _json(raw: bytes) -> dict:
    import json

    return json.loads(raw)


def test_create_route_sends_backend_field_names():
    seen: list = []
    _client(seen).create_route(
        "r", "slack", {"webhook_url": "https://hooks.example.test/x"}, filters={"severities": ["high", "critical"], "types": ["sast"], "personas": ["p"]}
    )
    method, path, raw = seen[0]
    body = _json(raw)
    assert (method, path) == ("POST", "/api/v1/finding-routes")
    assert body["destination_type"] == "slack"
    assert body["destination_config"] == {"webhook_url": "https://hooks.example.test/x"}
    assert body["conditions"] == {"min_severity": "high", "types": ["sast"], "personas": ["p"]}
    assert body["enabled"] is True
    assert "destination" not in body and "destinationConfig" not in body and "filters" not in body


def test_create_route_without_filters_omits_conditions():
    seen: list = []
    _client(seen).create_route("r", "jira", {"project_key": "X"})
    assert "conditions" not in _json(seen[0][2])


def test_update_route_maps_names_and_keeps_enabled_false():
    seen: list = []
    _client(seen).update_route("abc", enabled=False, destination="slack", filters={"severities": ["low"]})
    method, path, raw = seen[0]
    body = _json(raw)
    assert (method, path) == ("PATCH", "/api/v1/finding-routes/abc")
    assert body == {"enabled": False, "destination_type": "slack", "conditions": {"min_severity": "low"}}
