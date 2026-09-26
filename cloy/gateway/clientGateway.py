"""cloy/gateway/clientGateway.py — SDK client gateway for provider proxy mode.

Responsibility:
    SDK client gateway that overrides provider base URLs to route through the
    CLOY gateway proxy, authenticates with a tenant JWT for control-plane
    APIs, syncs policy with TTL cache, batches events, and fails closed when
    the backend is unreachable.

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

    Auth contract (current backend):
      - /api/v1/gateway/client/* → Authorization: Bearer <JWT>
      - /gateway/proxy/* → Cloy-Gateway-Key (CLOY_GATEWAY_PROXY_API_KEY)
      - client_token from register is session material, not a JWT replacement
"""

from __future__ import annotations

import logging
import os
import time
import uuid
from typing import Any, Dict, List, Mapping, Optional

import httpx

from ..constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT
from ..entitlements import (
    format_entitlement_http_error,
    format_monitor_only_message,
)
from ..proxy_identity import merge_proxy_identity_headers

logger = logging.getLogger(__name__)

_DEFAULT_POLICY_TTL = 300
_EVENT_BATCH_SIZE = 50
_EVENT_FLUSH_INTERVAL = 30.0
_MAX_QUEUED_EVENTS = 500

_STATUS_HINTS = {
    401: "Unauthorized — valid JWT required for gateway client APIs",
    403: "Forbidden — permission or feature flag denied (fail-closed)",
    404: "Not found — session or resource missing",
    409: "Conflict — resource state conflict",
    422: "Unprocessable entity — check session_id and request schema",
}


class GatewayApiError(Exception):
    """Raised when the gateway API returns an error response."""

    def __init__(
        self,
        message: str,
        status_code: int = 0,
        missing_module: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.missing_module = missing_module


def enrich_client_event(
    event: Mapping[str, Any],
    session_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Enrich a client DLP event for backend RASP forward (event_id/verdict/data_classes).

    Tenant is auth-scoped (MUST §12) — strip any client tenant override.
    """
    findings = event.get("evidence") if isinstance(event.get("evidence"), list) else []
    safe_findings: List[Dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        safe = {k: v for k, v in finding.items() if k != "value"}
        safe_findings.append(safe)
    data_classes = sorted(
        {
            str(f.get("subtype") or f.get("type") or "").strip()
            for f in safe_findings
            if f.get("subtype") or f.get("type")
        }
    )
    decision = str(event.get("decision") or event.get("verdict") or "allow").lower()
    context: Dict[str, Any] = {}
    for key in ("input", "output"):
        blob = event.get(key)
        if isinstance(blob, dict) and isinstance(blob.get("context"), dict):
            context = blob["context"]
            break
    enriched = dict(event)
    enriched["event_id"] = str(event.get("event_id") or uuid.uuid4().hex)[:128]
    enriched["timestamp"] = event.get("timestamp") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if session_id and not enriched.get("session_id"):
        enriched["session_id"] = session_id
    enriched["decision"] = decision
    enriched["verdict"] = str(event.get("verdict") or decision).lower()
    enriched["action_taken"] = str(event.get("action_taken") or decision).lower()
    enriched["channel"] = str(
        event.get("channel") or context.get("channel") or event.get("event_type") or "sdk"
    )[:64]
    if not enriched.get("data_classes"):
        enriched["data_classes"] = data_classes
    enriched["evidence"] = safe_findings
    enriched.pop("tenant_id", None)
    enriched.pop("tenantId", None)
    meta = enriched.get("metadata")
    if isinstance(meta, dict):
        clean_meta = dict(meta)
        clean_meta.pop("tenant_id", None)
        clean_meta.pop("tenantId", None)
        enriched["metadata"] = clean_meta
    return enriched


class ClientGateway:
    """SDK client gateway — provider proxy, policy sync, event batching.

    Reads configuration from environment variables:
        CLOY_GATEWAY_BASE_URL — Gateway API base URL (default: DEFAULT_BASE_URL).
        CLOY_GATEWAY_TOKEN — Tenant JWT for /api/v1/gateway/client/* auth.
        CLOY_GATEWAY_PROXY_API_KEY — Key for /gateway/proxy Cloy-Gateway-Key.
        CLOY_GATEWAY_MODEL_ALLOWLIST — Comma-separated allowed model IDs.
        CLOY_GATEWAY_POLICY_TTL — Policy cache TTL in seconds (default: 300).
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        token: Optional[str] = None,
        model_allowlist: Optional[List[str]] = None,
        policy_ttl: Optional[int] = None,
        proxy_api_key: Optional[str] = None,
        identity: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self._baseUrl = (base_url or os.getenv("CLOY_GATEWAY_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self._token = token or os.getenv("CLOY_GATEWAY_TOKEN", "")
        self._proxyKey = (
            proxy_api_key
            or os.getenv("CLOY_GATEWAY_PROXY_API_KEY", "")
            or self._token
        )
        allowlistEnv = os.getenv("CLOY_GATEWAY_MODEL_ALLOWLIST", "")
        self._modelAllowlist = model_allowlist or (
            [m.strip() for m in allowlistEnv.split(",") if m.strip()] if allowlistEnv else []
        )
        self._policyTtl = policy_ttl or int(os.getenv("CLOY_GATEWAY_POLICY_TTL", str(_DEFAULT_POLICY_TTL)))
        self._sessionId: Optional[str] = None
        self._clientToken: str = ""
        # Fail-closed: GenAI session DLP enforce only when backend says entitled:true.
        self._entitled: bool = False
        self._policyCache: Optional[Dict[str, Any]] = None
        self._policyCachedAt: float = 0.0
        self._eventBatch: List[Dict[str, Any]] = []
        self._lastFlush: float = time.monotonic()
        self._client: Optional[httpx.AsyncClient] = None
        self._identity: Optional[Dict[str, Any]] = dict(identity) if identity else None

    def set_identity(self, identity: Optional[Mapping[str, Any]]) -> None:
        """Replace or clear identity context used on proxy calls."""
        self._identity = dict(identity) if identity else None

    def get_identity(self) -> Optional[Dict[str, Any]]:
        return self._identity

    def _getHttpClient(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=DEFAULT_TIMEOUT)
        return self._client

    def _authHeaders(self) -> Dict[str, str]:
        """JWT Bearer for /api/v1/gateway/client/* (getCurrentUser)."""
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _gatewayKeyHeaders(self) -> Dict[str, str]:
        """Cloy-Gateway-Key for /gateway/proxy (env proxy key, not client_token)."""
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        key = self._proxyKey or self._token
        if key:
            headers["Cloy-Gateway-Key"] = key
        return headers

    def _applyEntitled(self, data: Optional[Dict[str, Any]]) -> None:
        """Apply SKU entitlement — absent/false → not entitled (fail-closed).

        ``entitled:false`` means genai_session_dlp is monitor-only.
        """
        if not isinstance(data, dict):
            self._entitled = False
            return
        if data.get("entitled") is True:
            self._entitled = True
        else:
            # Explicit false OR missing flag → monitor-only / not entitled.
            self._entitled = False
            if "entitled" in data:
                logger.info("ClientGateway: %s", format_monitor_only_message())

    def isEntitled(self) -> bool:
        """Return True only when the backend has confirmed entitled:true."""
        return self._entitled is True

    def enforcement_label(self) -> str:
        """Effective enforcement — entitled=false always stays monitor-only."""
        return "enforce" if self.isEntitled() else "monitor"

    def _raiseHttpError(self, resp: httpx.Response, action: str) -> None:
        """Map HTTP status codes to GatewayApiError with modular module hints."""
        if resp.is_success:
            return
        body: Any = None
        try:
            body = resp.json()
        except (ValueError, TypeError):
            body = {"detail": (resp.text or "")[:200]}
        message, missing = format_entitlement_http_error(
            resp.status_code, action, body, _STATUS_HINTS
        )
        if missing:
            logger.warning("ClientGateway: %s", message)
        raise GatewayApiError(message, resp.status_code, missing_module=missing)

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
            self._raiseHttpError(resp, "Registration")
            data = resp.json()
            self._sessionId = data.get("session_id")
            # Opaque client_token is session material — do not replace JWT Bearer.
            if data.get("client_token"):
                self._clientToken = str(data["client_token"])
            # Register response is not a policy bundle unless policies are present.
            if isinstance(data.get("policies"), list):
                self._policyCache = data
                self._policyCachedAt = time.monotonic()
            self._applyEntitled(data)
            return data
        except GatewayApiError:
            raise
        except httpx.HTTPError as exc:
            logger.error("ClientGateway.register failed: %s", exc)
            raise GatewayApiError(f"Registration failed: {exc}", 0) from exc

    async def getPolicy(self) -> Dict[str, Any]:
        """Fetch and cache the policy bundle. Fail-closed if backend unreachable.

        Returns:
            Policy bundle dict with policies list, version, and ttl_seconds.

        Raises:
            GatewayApiError: If the backend is unreachable and no cache exists.
        """
        if not self.isPolicyStale():
            return self._policyCache or {}

        if not self._sessionId:
            raise GatewayApiError(
                "No active session — call register() first (session_id required)",
                422,
            )

        client = self._getHttpClient()
        params = {"session_id": self._sessionId}
        try:
            resp = await client.get(
                f"{self._baseUrl}/api/v1/gateway/client/policy",
                params=params,
                headers=self._authHeaders(),
            )
            self._raiseHttpError(resp, "Policy sync")
            data = resp.json()
            self._policyCache = data
            self._policyCachedAt = time.monotonic()
            self._applyEntitled(data)
            return data
        except GatewayApiError as exc:
            if self._policyCache is not None and exc.status_code not in (401, 403):
                logger.warning(
                    "ClientGateway.getPolicy failed (%s) — using cache",
                    exc.status_code,
                )
                return self._policyCache
            raise
        except httpx.HTTPError as exc:
            logger.warning(
                "ClientGateway.getPolicy failed: %s — using cache=%s",
                exc,
                self._policyCache is not None,
            )
            if self._policyCache is not None:
                return self._policyCache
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
        if not self._sessionId:
            raise GatewayApiError(
                "No active session — call register() first (session_id required)",
                422,
            )
        client = self._getHttpClient()
        enriched = [enrich_client_event(evt, self._sessionId) for evt in events]
        body = {"session_id": self._sessionId, "events": enriched}
        try:
            resp = await client.post(
                f"{self._baseUrl}/api/v1/gateway/client/events",
                json=body,
                params={"session_id": self._sessionId},
                headers=self._authHeaders(),
            )
            self._raiseHttpError(resp, "Event upload")
            data = resp.json()
            self._applyEntitled(data)
            return data
        except GatewayApiError:
            raise
        except httpx.HTTPError as exc:
            logger.error("ClientGateway.uploadEvents failed: %s", exc)
            raise GatewayApiError(f"Event upload failed: {exc}") from exc

    async def heartbeat(self) -> Dict[str, Any]:
        """Send a heartbeat to update last_seen_at.

        Returns:
            Response dict with session_id and last_seen_at.
        """
        if not self._sessionId:
            raise GatewayApiError("No active session — call register() first", 422)
        client = self._getHttpClient()
        try:
            resp = await client.post(
                f"{self._baseUrl}/api/v1/gateway/client/heartbeat",
                params={"session_id": self._sessionId},
                headers=self._authHeaders(),
            )
            self._raiseHttpError(resp, "Heartbeat")
            return resp.json()
        except GatewayApiError:
            raise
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
            try:
                await self.getPolicy()
            except GatewayApiError:
                raise GatewayApiError(
                    "Cannot reach gateway and no cached policy — failing closed (DENY)"
                )

        url = f"{self.getProxyBaseUrl(provider)}/{path}"
        base_headers = {**self._gatewayKeyHeaders(), **(headers or {})}
        identity = self._identity or {}
        reqHeaders = merge_proxy_identity_headers(
            base_headers,
            workload_id=str(identity.get("workload_id") or identity.get("workloadId") or ""),
            lease_id=identity.get("lease_id") or identity.get("leaseId"),
            attestation=(
                identity.get("attestation")
                if isinstance(identity.get("attestation"), Mapping)
                else None
            ),
            nonce=identity.get("nonce"),
            scope=identity.get("scope"),
            agent_id=identity.get("agent_id") or identity.get("agentId"),
            run_id=identity.get("run_id") or identity.get("runId"),
            trace_id=identity.get("trace_id") or identity.get("traceId"),
        )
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
        """Queue an event for batch upload. Urgent on BLOCK/WARN/REDACT.

        Args:
            event: Client event payload dict.
        """
        enriched = enrich_client_event(event, self._sessionId)
        self._eventBatch.append(enriched)
        if len(self._eventBatch) > _MAX_QUEUED_EVENTS:
            overflow = len(self._eventBatch) - _MAX_QUEUED_EVENTS
            del self._eventBatch[:overflow]
        decision = str(enriched.get("decision", "")).lower()
        if decision in ("block", "warn", "redact"):
            logger.debug(
                "ClientGateway.queueEvent — urgent DLP verdict queued, flush recommended"
            )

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
