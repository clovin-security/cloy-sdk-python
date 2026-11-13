"""Lane I (2026-11-12): CloyClient.create_webhook sent url/targetTemplate; POST /pipeline/webhooks requires `target` (422 'Field required' for every call).
The SDK must send the API's contract: name, triggerType, persona, target, enabled (+ optional config, sourceFilter)."""
from __future__ import annotations

from typing import Any

import pytest

from cloy import CloyClient

pytestmark = [pytest.mark.unit]


def _client(monkeypatch) -> tuple[CloyClient, list[dict[str, Any]]]:
    sent: list[dict[str, Any]] = []
    client = CloyClient(api_key="cloy_live_" + "a" * 40, base_url="http://127.0.0.1:1")

    def fake_request(method, path, body=None, **_kw):
        sent.append({"method": method, "path": path, "body": body})
        return {"data": {"webhookId": "w1", "name": "n", "triggerType": "manual", "persona": "pentester", "status": "active"}}

    monkeypatch.setattr(client, "_request", fake_request)
    return client, sent


def test_create_webhook_sends_the_api_contract(monkeypatch):
    client, sent = _client(monkeypatch)
    client.create_webhook(name="ci", trigger_type="manual", persona="pentester", target="https://example.com")
    body = sent[0]["body"]
    assert body["target"] == "https://example.com"
    assert body["triggerType"] == "manual"
    assert "targetTemplate" not in body and "url" not in body


def test_create_webhook_keeps_the_old_target_template_keyword(monkeypatch):
    client, sent = _client(monkeypatch)
    client.create_webhook(name="ci", url="https://hook", trigger_type="manual", persona="pentester", target_template="https://example.com")
    assert sent[0]["body"]["target"] == "https://example.com"


def test_create_webhook_requires_a_target(monkeypatch):
    client, _ = _client(monkeypatch)
    with pytest.raises(ValueError):
        client.create_webhook(name="ci", trigger_type="manual", persona="pentester")
