"""Live finding 2026-12-10 (INT-236, SDK-022): GET /api/v1/integrations/{category}/connectors answers a bare JSON list; the client rejected it with
'JSON response was not an object', so list_connectors failed on every category that answers a list. It now returns {"connectors": [...]}."""
from __future__ import annotations

import httpx
import pytest

import cloy.enterprise_infra as mod
from cloy.enterprise_infra import EnterpriseInfraClient

pytestmark = [pytest.mark.unit]


def _client(monkeypatch, payload):
    real = httpx.Client

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    monkeypatch.setattr(mod.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    return EnterpriseInfraClient(bearer_token="t" * 30, base_url="http://127.0.0.1:1")


def test_list_connectors_accepts_a_bare_list(monkeypatch):
    out = _client(monkeypatch, [{"id": "jenkins"}, {"id": "gitlab"}]).list_connectors("cicd")
    assert out == {"connectors": [{"id": "jenkins"}, {"id": "gitlab"}]}


def test_list_connectors_keeps_an_object_answer(monkeypatch):
    out = _client(monkeypatch, {"data": {"connectors": [{"id": "x"}]}}).list_connectors("collaboration")
    assert out == {"connectors": [{"id": "x"}]}
