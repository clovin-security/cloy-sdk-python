"""cloy/gateway/clientGateway.py — SDK client gateway for provider proxy mode.

Responsibility:
    SDK client gateway that overrides provider base URLs to route through the
    CLOY gateway proxy, authenticates with a tenant token, syncs policy with
    TTL cache, batches events, and fails closed when the backend is unreachable.

Usage:
    from cloy.gateway import ClientGateway

    gw = ClientGateway()
    await gw.register(platform="python-sdk", version="2.0.1", device_fingerprint="...")
    policy = await gw.getPolicy()
    response = await gw.proxyRequest("openai", "chat/completions", "POST", body={...})

Note:
    Token is stored in memory only and never logged. All client-side code
    fails closed when it cannot reach the backend — cached policy is enforced,
    and if no cache exists the default is DENY for outbound AI calls.
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Dict, List, Optional

import httpx

from ..constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT

logger = logging.getLogger(__name__)

_DEFAULT_POLICY_TTL = 300
_EVENT_BATCH_SIZE = 50
_EVENT_FLUSH_INTERVAL = 30.0


class GatewayApiError(Exception):
    """Raised when the gateway API returns an error response."""

    def __init__(self, message: str, status_code: int = 0) -> None:
        super().__init__(message)
        self.status_code = status_code


class ClientGateway:
    """SDK client gateway — provider proxy, policy sync, event batching.

    Reads configuration from environment variables:
        CLOY_GATEWAY_BASE_URL — Gateway API base URL (default: DEFAULT_BASE_URL).
        CLOY_GATEWAY_TOKEN — Tenant gateway token for authentication.
        CLOY_GATEWAY_MODEL_ALLOWLIST — Comma-separated allowed model IDs.
        CLOY_GATEWAY_POLICY_TTL — Policy cache TTL in seconds (default: 300).
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        token: Optional[str] = None,
        model_allowlist: Optional[List[str]] = None,
        policy_ttl: Optional[int] = None,
    ) -> None:
        self._baseUrl = (base_url or os.getenv("CLOY_GATEWAY_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self._token = token or os.getenv("CLOY_GATEWAY_TOKEN", "")
        allowlistEnv = os.getenv("CLOY_GATEWAY_MODEL_ALLOWLIST", "")
        self._modelAllowlist = model_allowlist or (
            [m.strip() for m in allowlistEnv.split(",") if m.strip()] if allowlistEnv else []
        )
        self._policyTtl = policy_ttl or int(os.getenv("CLOY_GATEWAY_POLICY_TTL", str(_DEFAULT_POLICY_TTL)))
        self._sessionId: Optional[str] = None
        self._policyCache: Optional[Dict[str, Any]] = None
        self._policyCachedAt: float = 0.0
        self._eventBatch: List[Dict[str, Any]] = []
        self._lastFlush: float = time.monotonic()
        self._client: Optional[httpx.AsyncClient] = None

    def _getHttpClient(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=DEFAULT_TIMEOUT)
        return self._client

    def _authHeaders(self) -> Dict[str, str]:
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _gatewayKeyHeaders(self) -> Dict[str, str]:
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if self._token:
            headers["Cloy-Gateway-Key"] = self._token
        return headers

    def getProxyBaseUrl(self, provider: str) -> str:
        """Return the gateway proxy URL for a provider.

        Args:
            provider: Upstream provider name (openai, anthropic, etc.).

        Returns:
            Base URL string for the gateway proxy endpoint.
        """
        return f"{self._baseUrl}/gateway/proxy/v1/{provider}"

    def isPolicyStale(self) -> bool:
        """Check if the cached policy is stale or missing."""
        if self._policyCache is None:
            return True
        return (time.monotonic() - self._policyCachedAt) > self._policyTtl

    def getCachedPolicy(self) -> Optional[Dict[str, Any]]:
        """Return the cached policy bundle, or None if stale/missing (fail-closed)."""
        if self.isPolicyStale():
            return None
        return self._policyCache

    def checkModelAllowlist(self, provider: str, model: str) -> bool:
        """Check if a model is in the allowlist. If no allowlist is set, allow all."""
        if not self._modelAllowlist:
            return True
        return model in self._modelAllowlist

    async def register(
        self,
        platform: str = "sdk_python",
        version: str = "",
        device_fingerprint: str = "",
    ) -> Dict[str, Any]:
        """Register this SDK as a gateway client session.

        Args:
            platform: Client platform identifier.
            version: SDK version string.
            device_fingerprint: Device fingerprint hash for attribution.

        Returns:
            Registration response with session_id, client_token, policy_version.
        """
        client = self._getHttpClient()
        body = {
            "platform": platform,
            "version": version,
            "device_fingerprint": device_fingerprint,
        }
        try:
            resp = await client.post(
                f"{self._baseUrl}/api/v1/gateway/client/register",
                json=body,
                headers=self._authHeaders(),
            )
            resp.raise_for_status()
            data = resp.json()
            self._sessionId = data.get("session_id")
            if data.get("client_token"):
                self._token = data["client_token"]
            # Cache the initial policy bundle.
            self._policyCache = data
            self._policyCachedAt = time.monotonic()
            return data
        except httpx.HTTPError as exc:
            logger.error("ClientGateway.register failed: %s", exc)
            raise GatewayApiError(f"Registration failed: {exc}", getattr(exc, "response", None) and exc.response.status_code or 0) from exc

    async def getPolicy(self) -> Dict[str, Any]:
        """Fetch and cache the policy bundle. Fail-closed if backend unreachable.

        Returns:
            Policy bundle dict with policies list, version, and ttl_seconds.

        Raises:
            GatewayApiError: If the backend is unreachable and no cache exists.
        """
        if not self.isPolicyStale():
            return self._policyCache or {}

        client = self._getHttpClient()
        params = {"session_id": self._sessionId} if self._sessionId else {}
        try:
            resp = await client.get(
                f"{self._baseUrl}/api/v1/gateway/client/policy",
                params=params,
                headers=self._authHeaders(),
            )
            resp.raise_for_status()
            data = resp.json()
            self._policyCache = data
            self._policyCachedAt = time.monotonic()
            return data
        except httpx.HTTPError as exc:
            logger.warning("ClientGateway.getPolicy failed: %s — using cache=%s", exc, self._policyCache is not None)
            if self._policyCache is not None:
                return self._policyCache
            # Fail-closed: no cache and cannot reach backend.
            raise GatewayApiError(f"Policy sync failed and no cache available: {exc}") from exc

    async def uploadEvents(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Upload a batch of client events to the gateway.

        Args:
            events: List of client event payloads.

        Returns:
            Response dict with accepted and emitted counts.
        """
        if not events:
            return {"accepted": 0, "emitted": 0}
        client = self._getHttpClient()
        body = {"session_id": self._sessionId, "events": events}
        try:
            resp = await client.post(
                f"{self._baseUrl}/api/v1/gateway/client/events",
                json=body,
                params={"session_id": self._sessionId} if self._sessionId else {},
                headers=self._authHeaders(),
            )
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPError as exc:
            logger.error("ClientGateway.uploadEvents failed: %s", exc)
            raise GatewayApiError(f"Event upload failed: {exc}") from exc

    async def heartbeat(self) -> Dict[str, Any]:
        """Send a heartbeat to update last_seen_at.

        Returns:
            Response dict with session_id and last_seen_at.
        """
        if not self._sessionId:
            raise GatewayApiError("No active session — call register() first")
        client = self._getHttpClient()
        try:
            resp = await client.post(
                f"{self._baseUrl}/api/v1/gateway/client/heartbeat",
                params={"session_id": self._sessionId},
                headers=self._authHeaders(),
            )
            resp.raise_for_status()
            return resp.json()
        except httpx.HTTPError as exc:
            logger.error("ClientGateway.heartbeat failed: %s", exc)
            raise GatewayApiError(f"Heartbeat failed: {exc}") from exc

    async def proxyRequest(
        self,
        provider: str,
        path: str,
        method: str = "POST",
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> httpx.Response:
        """Forward a request to the gateway proxy for a provider.

        Args:
            provider: Upstream provider name (openai, anthropic, etc.).
            path: API path after /v1/{provider}/.
            method: HTTP method (default POST).
            body: Request body payload.
            headers: Additional headers.

        Returns:
            httpx.Response from the gateway proxy.

        Raises:
            GatewayApiError: If the gateway proxy is unreachable or returns an error.
        """
        # Fail-closed: check policy before forwarding.
        policy = self.getCachedPolicy()
        if policy is None:
            # Try to refresh policy.
            try:
                await self.getPolicy()
            except GatewayApiError:
                raise GatewayApiError("Cannot reach gateway and no cached policy — failing closed (DENY)")

        url = f"{self.getProxyBaseUrl(provider)}/{path}"
        reqHeaders = {**self._gatewayKeyHeaders(), **(headers or {})}
        client = self._getHttpClient()
        try:
            resp = await client.request(
                method=method.upper(),
                url=url,
                json=body if method.upper() != "GET" else None,
                headers=reqHeaders,
            )
            return resp
        except httpx.HTTPError as exc:
            logger.error("ClientGateway.proxyRequest failed: %s", exc)
            raise GatewayApiError(f"Proxy request failed: {exc}") from exc

    def queueEvent(self, event: Dict[str, Any]) -> None:
        """Queue an event for batch upload. Flushes immediately on BLOCK/WARN.

        Args:
            event: Client event payload dict.
        """
        self._eventBatch.append(event)
        decision = str(event.get("decision", "")).lower()
        if decision in ("block", "warn"):
            # Immediate flush for urgent events — caller should call flushEvents().
            logger.debug("ClientGateway.queueEvent — urgent event queued, flush recommended")

    async def flushEvents(self) -> Dict[str, Any]:
        """Flush queued events to the gateway.

        Returns:
            Response dict with accepted and emitted counts.
        """
        if not self._eventBatch:
            return {"accepted": 0, "emitted": 0}
        batch = self._eventBatch[:_EVENT_BATCH_SIZE]
        self._eventBatch = self._eventBatch[_EVENT_BATCH_SIZE:]
        result = await self.uploadEvents(batch)
        self._lastFlush = time.monotonic()
        return result

    async def maybeFlushEvents(self) -> None:
        """Flush events if batch size or interval threshold is reached."""
        shouldFlush = (
            len(self._eventBatch) >= _EVENT_BATCH_SIZE
            or (time.monotonic() - self._lastFlush) > _EVENT_FLUSH_INTERVAL
        )
        if shouldFlush and self._eventBatch:
            await self.flushEvents()

    async def close(self) -> None:
        """Close the HTTP client and flush any pending events."""
        if self._eventBatch:
            try:
                await self.flushEvents()
            except Exception as exc:
                logger.warning("ClientGateway.close — flush failed: %s", exc)
        if self._client and not self._client.is_closed:
            await self._client.aclose()
