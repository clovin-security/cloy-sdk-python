"""ClientGateway client-side enforcement tests (Phase 7).

Covers the local DLP prompt hook, policy-mode-aware fail-closed evaluation,
the offline event re-queue, and the heartbeat lifecycle.
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from cloy.gateway.clientGateway import (
    _MAX_QUEUED_EVENTS,
    ClientGateway,
    GatewayApiError,
)


def _gateway() -> ClientGateway:
    return ClientGateway(base_url="https://api.example.test", token="jwt-user")


def _seedPolicy(gw: ClientGateway, policies: list) -> None:
    """Seed a fresh policy cache without any HTTP round-trip."""
    gw._policyCache = {"policies": policies, "version": "1", "ttl_seconds": 300}
    import time

    gw._policyCachedAt = time.monotonic()


class TestScanPrompt:
    """Local DLP hook on outbound prompt payloads."""

    async def test_clean_prompt_allows_without_event(self) -> None:
        gw = _gateway()
        result = await gw.scanPrompt("Summarize this quarterly report")
        assert result["decision"] == "allow"
        assert result["findings"] == []
        assert gw._eventBatch == []

    async def test_secret_prompt_blocks_when_policy_enforces(self) -> None:
        gw = _gateway()
        _seedPolicy(
            gw,
            [{"type": "input", "mode": "block", "enabled": True, "scope": "all"}],
        )
        result = await gw.scanPrompt("key: -----BEGIN RSA PRIVATE KEY-----")
        assert result["decision"] == "block"
        assert result["verdict"] == "block"
        assert result["mode"] == "block"
        assert result["findings"][0]["subtype"] == "private_key"
        # Findings are value-free — no matched secret leaves the process.
        assert all("value" not in f for f in result["findings"])
        assert len(gw._eventBatch) == 1
        assert gw._eventBatch[0]["event_type"] == "input_check"

    async def test_block_downgrades_to_redact_when_policy_monitors(self) -> None:
        gw = _gateway()
        _seedPolicy(
            gw,
            [{"type": "input", "mode": "monitor", "enabled": True, "scope": "all"}],
        )
        secret = "-----BEGIN RSA PRIVATE KEY-----"
        result = await gw.scanPrompt(f"deploy key {secret}")
        assert result["verdict"] == "block"
        assert result["decision"] == "redact"
        assert "[REDACTED:" in result["redacted_text"]
        assert secret not in result["redacted_text"]

    async def test_nested_payload_dict_scanned(self) -> None:
        gw = _gateway()
        _seedPolicy(
            gw,
            [{"type": "input", "mode": "block", "enabled": True, "scope": "all"}],
        )
        payload = {
            "messages": [
                {"role": "user", "content": "paste this: -----BEGIN RSA PRIVATE KEY-----"}
            ]
        }
        result = await gw.scanPrompt(payload)
        assert result["decision"] == "block"
        assert any(f["subtype"] == "private_key" for f in result["findings"])


class TestEvaluateAction:
    """Policy-mode-aware fail-closed evaluation."""

    async def test_fresh_policy_block_mode_wins(self) -> None:
        gw = _gateway()
        _seedPolicy(
            gw,
            [
                {"type": "input", "mode": "monitor", "enabled": True},
                {"type": "input", "mode": "block", "enabled": True},
            ],
        )
        assert await gw.evaluateAction("input", "low") == "block"

    async def test_fresh_policy_monitor_mode(self) -> None:
        gw = _gateway()
        _seedPolicy(
            gw, [{"type": "input", "mode": "monitor", "enabled": True}]
        )
        assert await gw.evaluateAction("input", "high") == "monitor"

    async def test_no_matching_policy_falls_back_by_risk(self) -> None:
        gw = _gateway()
        _seedPolicy(gw, [{"type": "output", "mode": "block", "enabled": True}])
        assert await gw.evaluateAction("input", "high") == "block"
        assert await gw.evaluateAction("input", "medium") == "monitor"

    async def test_stale_policy_offline_fails_closed_for_high_risk(self) -> None:
        gw = _gateway()
        gw._sessionId = "sess-1"
        gw._clientToken = "client-token"
        gw._policyCache = {"policies": [], "version": "1", "ttl_seconds": 300}
        import time

        gw._policyCachedAt = time.monotonic() - 10_000  # stale
        # getPolicy refresh fails (backend unreachable) — cache stays stale.
        gw._client = MagicMock()
        gw._client.is_closed = False
        gw._client.get = AsyncMock(side_effect=GatewayApiError("offline", 0))
        assert await gw.evaluateAction("input", "high") == "block"
        assert await gw.evaluateAction("input", "low") == "monitor"

    async def test_no_policy_at_all_offline_fails_closed_for_high_risk(self) -> None:
        gw = _gateway()
        gw._sessionId = "sess-1"
        gw._clientToken = "client-token"
        gw._client = MagicMock()
        gw._client.is_closed = False
        gw._client.get = AsyncMock(side_effect=GatewayApiError("offline", 0))
        assert await gw.evaluateAction("model", "high") == "block"
        assert await gw.evaluateAction("model", "low") == "monitor"


class TestOfflineEventQueue:
    """Transient upload failures re-queue instead of dropping events."""

    async def test_transport_failure_requeues_batch(self) -> None:
        gw = _gateway()
        gw._sessionId = "sess-1"
        gw._clientToken = "client-token"
        gw.queueEvent({"event_type": "input_check", "decision": "block"})
        assert len(gw._eventBatch) == 1

        gw._client = MagicMock()
        gw._client.is_closed = False
        gw._client.post = AsyncMock(side_effect=GatewayApiError("offline", 0))
        with pytest.raises(GatewayApiError):
            await gw.flushEvents()
        # The batch is back at the front of the queue — nothing lost.
        assert len(gw._eventBatch) == 1
        assert gw._eventBatch[0]["event_type"] == "input_check"

    async def test_permanent_rejection_does_not_requeue(self) -> None:
        gw = _gateway()
        gw._sessionId = "sess-1"
        gw._clientToken = "client-token"
        gw.queueEvent({"event_type": "input_check", "decision": "warn"})
        gw._client = MagicMock()
        gw._client.is_closed = False
        gw._client.post = AsyncMock(side_effect=GatewayApiError("denied", 403))
        with pytest.raises(GatewayApiError):
            await gw.flushEvents()
        assert gw._eventBatch == []

    async def test_requeue_respects_max_queue_bound(self) -> None:
        gw = _gateway()
        gw._sessionId = "sess-1"
        gw._clientToken = "client-token"
        gw._eventBatch = [{"event_type": "e", "decision": "warn"}] * (
            _MAX_QUEUED_EVENTS + 60
        )
        gw._client = MagicMock()
        gw._client.is_closed = False
        gw._client.post = AsyncMock(side_effect=GatewayApiError("offline", 0))
        with pytest.raises(GatewayApiError):
            await gw.flushEvents()
        assert len(gw._eventBatch) == _MAX_QUEUED_EVENTS


class TestHeartbeatLifecycle:
    """Background heartbeat / policy-sync / flush loop."""

    async def test_start_requires_session(self) -> None:
        gw = _gateway()
        with pytest.raises(GatewayApiError) as excInfo:
            await gw.startHeartbeat()
        assert excInfo.value.status_code == 422

    async def test_start_stop_roundtrip(self) -> None:
        gw = _gateway()
        gw._sessionId = "sess-1"
        gw._clientToken = "client-token"
        gw.heartbeat = AsyncMock(return_value={})
        gw.getPolicy = AsyncMock(return_value={"policies": []})
        gw.maybeFlushEvents = AsyncMock(return_value=None)
        assert await gw.startHeartbeat(intervalSeconds=0.05) is True
        assert await gw.startHeartbeat(intervalSeconds=0.05) is False  # idempotent
        await gw.stopHeartbeat()
        assert gw._heartbeatTask is None

    async def test_close_stops_heartbeat(self) -> None:
        gw = _gateway()
        gw._sessionId = "sess-1"
        gw._clientToken = "client-token"
        await gw.startHeartbeat(intervalSeconds=0.05)
        gw._client = MagicMock()
        gw._client.is_closed = True
        await gw.close()
        assert gw._heartbeatTask is None


class TestProviderOverrides:
    """Base-URL override map for AI SDK clients."""

    def test_overrides_point_at_gateway_proxy(self) -> None:
        gw = _gateway()
        overrides = gw.getProviderOverrides(providers=["openai"])
        assert overrides == {
            "openai": "https://api.example.test/gateway/proxy/v1/openai"
        }

    def test_invalid_provider_slug_rejected(self) -> None:
        gw = _gateway()
        with pytest.raises(GatewayApiError):
            gw.getProxyBaseUrl("../etc/passwd")
        with pytest.raises(GatewayApiError):
            gw.getProxyBaseUrl("openai?x=1")
