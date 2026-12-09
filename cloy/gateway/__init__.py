"""
Client Gateway — on-device enforcement and telemetry layer for the CLOY SDK.

Provides the ``ClientGateway`` class for SDK proxy mode: provider base URL
override, tenant token auth, policy sync with TTL cache, event batching,
and fail-closed behavior when the backend is unreachable.

Usage:
    from cloy.gateway import ClientGateway

    gw = ClientGateway()
    await gw.register(platform="python-sdk", version="1.0.0", device_fingerprint="...")
    policy = await gw.getPolicy()

Note:
    Token is stored in memory only and never logged. All client-side code
    fails closed when it cannot reach the backend — cached policy is enforced,
    and if no cache exists the default is DENY for outbound AI calls.
"""

from __future__ import annotations

from .clientGateway import ClientGateway, GatewayApiError, enrich_client_event

__all__ = ["ClientGateway", "GatewayApiError", "enrich_client_event"]
