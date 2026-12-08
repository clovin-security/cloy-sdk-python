"""RaspSensorClient transport tests against a mocked httpx transport (RASP-8)."""

from __future__ import annotations

import json

import httpx
import pytest

import cloy.rasp as raspMod
from cloy.rasp import RaspApiError, RaspRegisterRequest, RaspSensorClient, build_dlp_rasp_event


def _install(monkeypatch, status=200, body=None):
    calls: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        return httpx.Response(status, json=body if body is not None else {})

    realClient = httpx.Client
    monkeypatch.setattr(
        raspMod.httpx,
        "Client",
        lambda **kw: realClient(transport=httpx.MockTransport(handler), **kw),
    )
    return calls


def test_requires_credential():
    with pytest.raises(ValueError):
        RaspSensorClient()


def test_register_strips_tenant_and_adopts_agent_token(monkeypatch):
    calls = _install(monkeypatch, body={"agent_token": " tok-1 "})
    c = RaspSensorClient(bearer_token="jwt", base_url="https://x.test/")
    c.register(
        RaspRegisterRequest(
            agent_id="a1", application="app", language="python",
            tenant_id="evil", metadata={"tenant_id": "evil", "tenantId": "e", "ok": 1},
        )
    )
    req = calls[0]
    assert str(req.url) == "https://x.test/api/v1/rasp/agents/register"
    sent = json.loads(req.content)
    assert "tenant_id" not in sent and sent["metadata"] == {"ok": 1}
    assert req.headers["authorization"] == "Bearer jwt"
    assert c.agent_token == "tok-1"


def test_later_calls_use_agent_token_and_policies_param(monkeypatch):
    calls = _install(monkeypatch, body={"ok": True})
    c = RaspSensorClient(bearer_token="jwt", agent_token="agent")
    c.ingest_telemetry("a1", [])
    c.list_policies()
    assert calls[0].headers["authorization"] == "Bearer agent"
    assert calls[1].url.params["enabled"] == "true"


def test_http_error_maps_to_rasp_api_error(monkeypatch):
    _install(monkeypatch, status=403, body={"detail": "no"})
    c = RaspSensorClient(bearer_token="jwt")
    with pytest.raises(RaspApiError) as ei:
        c.evaluate_tool_call("t")
    assert ei.value.status_code == 403


def test_dlp_event_drops_values_and_tenant():
    ev = build_dlp_rasp_event(
        agent_id="a", decision="block",
        findings=[{"type": "pan", "value": "4111"}], metadata={"tenant_id": "x"},
    )
    assert ev["blocked"] is True
    assert "4111" not in json.dumps(ev)
    assert "tenant_id" not in ev["metadata"]
