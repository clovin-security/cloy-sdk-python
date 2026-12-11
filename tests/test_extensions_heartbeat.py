"""L19 (2026-12-10): ExtensionsClient.heartbeat(network_latency_ms=12.5) was a live 422: HeartbeatRequest.networkLatencyMs is an integer."""
from __future__ import annotations

import pytest

from cloy import ExtensionsClient

pytestmark = [pytest.mark.unit]


def test_fractional_latency_is_sent_as_whole_milliseconds(monkeypatch):
    client = ExtensionsClient(api_key="cloy_live_" + "a" * 40, base_url="http://127.0.0.1:1")
    sent = []
    monkeypatch.setattr(client, "_request", lambda method, path, body=None, params=None: sent.append(body) or {"data": {"ack": True}})
    client.heartbeat("s" * 36, "2026-12-10T00:00:00+00:00", network_latency_ms=12.5)
    assert sent[0]["networkLatencyMs"] == 12 or sent[0]["networkLatencyMs"] == 13
    assert isinstance(sent[0]["networkLatencyMs"], int)
