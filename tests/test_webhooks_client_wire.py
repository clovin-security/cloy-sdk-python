"""R25-10 live finding (SDK-006): WebhooksClient contract drift vs
/api/v1/webhooks.

- create_webhook sent {name, url, events, enabled, secret?}; the backend
  IntegrationsCreateWebhookRequest accepts only {url, events, description}
  (events are the WebhookEvent enum). name/secret/enabled were silently
  dropped: the webhook lost its display name, the caller-supplied HMAC secret
  never applied (the server generates and returns the real secret once), and
  enabled=False still created an ACTIVE webhook.
- list_events hit GET /events which returns the static subscribable-event
  catalog and ignores webhookId/status/limit; the delivery log lives at
  GET /deliveries with exactly those filters.
"""
from __future__ import annotations

import json

import httpx
import pytest

from cloy.webhooks import WebhooksClient

pytestmark = [pytest.mark.unit]


def _client(seen: list, responder=None) -> WebhooksClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.url.query, request.content))
        if responder:
            return responder(request)
        return httpx.Response(200, json={"success": True, "data": {"id": "w1"}})

    client = WebhooksClient(bearer_token="t" * 30, base_url="http://127.0.0.1:1")
    client._http = httpx.Client(base_url="http://127.0.0.1:1", transport=httpx.MockTransport(handler))
    return client


def _json(raw: bytes) -> dict:
    return json.loads(raw)


def test_create_webhook_maps_name_to_description_and_drops_unsupported_fields():
    seen: list = []
    _client(seen).create_webhook(
        name="ci-hook",
        url="https://example.com/hook",
        events=["agent.completed", "vulnerability.found"],
    )
    method, path, _query, raw = seen[0]
    body = _json(raw)
    assert (method, path) == ("POST", "/api/v1/webhooks")
    assert body == {
        "url": "https://example.com/hook",
        "events": ["agent.completed", "vulnerability.found"],
        "description": "ci-hook",
    }
    assert "name" not in body and "secret" not in body and "enabled" not in body


def test_create_webhook_rejects_secret_the_api_cannot_honour():
    seen: list = []
    client = _client(seen)
    with pytest.raises(ValueError, match="secret"):
        client.create_webhook("n", "https://example.com/h", ["agent.completed"], secret="user-supplied")
    assert seen == []


def test_create_webhook_rejects_enabled_false_the_api_cannot_honour():
    seen: list = []
    client = _client(seen)
    with pytest.raises(ValueError, match="enabled"):
        client.create_webhook("n", "https://example.com/h", ["agent.completed"], enabled=False)
    assert seen == []


def test_list_events_reads_the_delivery_log_with_filters():
    seen: list = []

    def responder(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "success": True,
                "data": {
                    "deliveries": [
                        {"id": "d1", "webhookId": "w1", "eventType": "agent.completed",
                         "status": "delivered", "responseCode": 200, "createdAt": "2026-12-14T00:00:00Z"}
                    ],
                    "total": 1,
                },
            },
        )

    out = _client(seen, responder).list_events(webhook_id="w1", status="delivered", limit=10)
    method, path, query, _raw = seen[0]
    assert (method, path) == ("GET", "/api/v1/webhooks/deliveries")
    assert b"webhookId=w1" in query and b"status=delivered" in query and b"limit=10" in query
    assert out == {
        "events": [
            {"id": "d1", "webhookId": "w1", "eventType": "agent.completed",
             "status": "delivered", "responseCode": 200, "createdAt": "2026-12-14T00:00:00Z"}
        ],
        "total": 1,
    }
