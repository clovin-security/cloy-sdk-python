"""
VpnClient — VPN & Network Access

Manages VPN provider connections for secure network access during
security assessments. Supports provider credential management,
connect/disconnect, routing, DNS configuration, and reachability testing.

Usage:
    from cloy import VpnClient
    vpn = VpnClient(bearer_token="eyJ...")
    vpn.save_credentials(provider_id="tailscale", credentials={"api_key": "ts-..."})
    status = vpn.connect_and_wait(provider_id="tailscale")

Note:
    Base path: /api/v1/integrations/vpn/
    Auth:       Authorization: Bearer <token> or X-Cloy-Api-Key for pipeline keys
    Tier:       ENTERPRISE required for credentials and connect
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

import httpx

from .auth import build_auth_headers
from .constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, USER_AGENT
from .exceptions import VpnApiError

BASE_PATH = "/api/v1/integrations/vpn"

_RETRY_STATUSES = {429, 503, 502, 504}
_MAX_RETRIES = 3
_RETRY_BASE_DELAY = 1.0
_IDEMPOTENT_METHODS = {"POST", "PUT", "PATCH"}


# =============================================================================
# RESULT DATACLASSES
# =============================================================================

@dataclass
class VpnProviderInfo:
    """Information about a supported VPN provider.

    Attributes:
        id: Unique provider identifier.
        name: Human-readable provider name.
        protocol: VPN protocol (e.g. wireguard, openvpn, tailscale).
        category: Provider category (e.g. commercial, self-hosted).
        description: Provider description.
        required_fields: List of required credential field names.
        optional_fields: List of optional credential field names.
    """
    id: str
    name: str
    protocol: str
    category: str
    description: str
    required_fields: list[str]
    optional_fields: list[str]

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "VpnProviderInfo":
        """Build a VpnProviderInfo from an API response dict.

        Args:
            d: Provider payload from the VPN API.

        Returns:
            Populated VpnProviderInfo instance.
        """
        return cls(
            id=d.get("id", ""),
            name=d.get("name", ""),
            protocol=d.get("protocol", ""),
            category=d.get("category", ""),
            description=d.get("description", ""),
            required_fields=d.get("requiredFields", []),
            optional_fields=d.get("optionalFields", []),
        )


@dataclass
class VpnStatus:
    """Current VPN connection status.

    Attributes:
        provider_id: The VPN provider ID.
        connected: Whether the VPN is currently connected.
        status: Status string (connected, connecting, disconnected, error, etc.).
        ip: Assigned VPN IP address.
        latency_ms: Current connection latency in milliseconds.
        uptime: Human-readable uptime string.
        details: Additional status details.
    """
    provider_id: str
    connected: bool
    status: str
    ip: Optional[str] = None
    latency_ms: Optional[float] = None
    uptime: Optional[str] = None
    details: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "VpnStatus":
        """Build a VpnStatus from an API response dict.

        Args:
            d: Status payload from the VPN API.

        Returns:
            Populated VpnStatus instance.
        """
        return cls(
            provider_id=d.get("providerId", ""),
            connected=d.get("connected", False),
            status=d.get("status", ""),
            ip=d.get("ip"),
            latency_ms=d.get("latencyMs"),
            uptime=d.get("uptime"),
            details=d.get("details", {}),
        )


# =============================================================================
# VPN CLIENT
# =============================================================================

class VpnClient:
    """
    Cloy VPN & Network Access client.

    Manages VPN provider connections, credentials, routing, and DNS
    configuration for secure network access during pentests.

    Usage:
        from cloy import VpnClient
        vpn = VpnClient(bearer_token="eyJ...")
        vpn.save_credentials(provider_id="tailscale", credentials={"api_key": "ts-..."})
        status = vpn.connect_and_wait(provider_id="tailscale")

    Note:
        All POST requests include an Idempotency-Key header
        to prevent duplicate execution on network retry.
    """

    def __init__(
        self,
        bearer_token: Optional[str] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        on_request: Optional[Callable[[str, str, dict[str, str]], None]] = None,
        on_response: Optional[Callable[[str, str, int, float, str], None]] = None,
    ) -> None:
        """Initialize the VpnClient.

        Args:
            bearer_token: JWT bearer token for authentication. Can also be set
                via the ``CLOY_BEARER_TOKEN`` environment variable.
            api_key: Pipeline API key (``cloy_live_*`` / ``cloy_sk_*``). Can also
                be set via ``CLOY_API_KEY``.
            base_url: Base URL for the Cloy API. Defaults to
                ``https://api.clovinsec.com``. Can also be set via
                ``CLOY_BASE_URL``.
            timeout: HTTP request timeout in seconds (default 30.0).
            on_request: Optional callback ``(method, path, headers)`` called before
                each request.
            on_response: Optional callback ``(method, path, status, duration, request_id)``
                called after each response.

        Raises:
            ValueError: If neither bearer_token nor api_key is provided.
        """
        token = bearer_token or os.environ.get("CLOY_BEARER_TOKEN", "")
        key = api_key or os.environ.get("CLOY_API_KEY", "")
        if not token and not key:
            raise ValueError(
                "bearer_token or api_key is required. "
                "Set CLOY_BEARER_TOKEN / CLOY_API_KEY or pass credentials explicitly."
            )
        self._api_key = key.strip() or None
        self._token = token.strip() or None
        self._base_url = (base_url or os.environ.get("CLOY_BASE_URL", DEFAULT_BASE_URL)).rstrip("/")
        self._timeout = timeout
        self._on_request = on_request
        self._on_response = on_response
        self._last_request_id: str = ""
        self._http = httpx.Client(
            base_url=self._base_url,
            headers={
                **build_auth_headers(api_key=self._api_key, bearer_token=self._token),
                "User-Agent": USER_AGENT,
            },
            timeout=self._timeout,
        )

    @property
    def last_request_id(self) -> str:
        """Request ID of the most recent API call."""
        return self._last_request_id

    def close(self) -> None:
        """Close the underlying httpx client and release resources."""
        self._http.close()

    def __enter__(self) -> "VpnClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    # =========================================================================
    # HTTP HELPER
    # =========================================================================

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        params: Optional[dict[str, str]] = None,
    ) -> dict[str, Any]:
        url = f"{BASE_PATH}{path}"
        req_id = secrets.token_urlsafe(16)
        extra_headers: dict[str, str] = {
            "X-Cloy-Request-Id": req_id,
        }
        self._last_request_id = req_id
        if method in _IDEMPOTENT_METHODS:
            extra_headers["Idempotency-Key"] = secrets.token_urlsafe(24)

        if self._on_request:
            self._on_request(method, path, extra_headers)
        start = time.monotonic()

        delay = _RETRY_BASE_DELAY
        last_exc: Exception = VpnApiError("No attempts made", 0)
        for attempt in range(_MAX_RETRIES + 1):
            try:
                resp = self._http.request(method, url, json=body, params=params, headers=extra_headers)
            except httpx.TimeoutException as e:
                raise VpnApiError(f"Request timed out: {e}", 0) from e
            except httpx.RequestError as e:
                raise VpnApiError(f"Network error: {e}", 0) from e

            if resp.status_code not in _RETRY_STATUSES:
                break

            if attempt == _MAX_RETRIES:
                last_exc = VpnApiError(f"Server error after {_MAX_RETRIES} retries", resp.status_code, {})
                break

            retry_after = resp.headers.get("Retry-After", "")
            try:
                delay = float(retry_after)
            except (ValueError, TypeError):
                delay = min(delay * 2, 60.0)
            time.sleep(delay)
        else:
            if self._on_response:
                self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)
            raise last_exc

        try:
            data = resp.json()
        except (json.JSONDecodeError, ValueError) as exc:
            raise VpnApiError(
                f"Invalid JSON response: {exc}",
                resp.status_code,
                {"raw": (resp.text or "")[:500]},
            ) from exc

        if self._on_response:
            self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)

        if not resp.is_success:
            payload = data if isinstance(data, dict) else {"raw": (resp.text or "")[:500]}
            msg = (
                payload.get("detail") or payload.get("message") or resp.reason_phrase
                if isinstance(payload, dict)
                else resp.reason_phrase
            )
            raise VpnApiError(str(msg), resp.status_code, payload)

        if not isinstance(data, dict):
            raise VpnApiError(
                f"JSON response was not an object (type={type(data).__name__})",
                resp.status_code,
                {"raw": (resp.text or "")[:500]},
            )
        return data

    # =========================================================================
    # PROVIDERS
    # =========================================================================

    def list_providers(self, category: Optional[str] = None) -> list[VpnProviderInfo]:
        """List all supported VPN providers.

        Args:
            category: Filter by provider category (e.g. "commercial", "self-hosted").

        Returns:
            List of VpnProviderInfo objects.
        """
        params: dict[str, str] = {}
        if category:
            params["category"] = category
        resp = self._request("GET", "/providers", params=params)
        items = resp if isinstance(resp, list) else resp.get("data", [])
        return [VpnProviderInfo.from_dict(p) for p in items]

    def get_provider(self, provider_id: str) -> VpnProviderInfo:
        """Get details for a specific VPN provider.

        Args:
            provider_id: ID of the provider to retrieve.

        Returns:
            VpnProviderInfo with provider details and required fields.
        """
        resp = self._request("GET", f"/providers/{provider_id}")
        return VpnProviderInfo.from_dict(resp if isinstance(resp, dict) and "id" in resp else resp.get("data", resp))

    # =========================================================================
    # CREDENTIALS
    # =========================================================================

    def save_credentials(
        self, provider_id: str, credentials: dict[str, str]
    ) -> dict[str, Any]:
        """Save VPN credentials for a provider.

        Credentials are stored encrypted in Supabase Vault per tenant.

        Args:
            provider_id: VPN provider ID.
            credentials: Dict of credential field names to values.

        Returns:
            dict with operation result.
        """
        resp = self._request("POST", "/credentials", {
            "providerId": provider_id,
            "credentials": credentials,
        })
        return resp.get("data", resp)

    # =========================================================================
    # CONNECT / DISCONNECT
    # =========================================================================

    def connect(
        self, provider_id: str, config: Optional[dict[str, Any]] = None
    ) -> VpnStatus:
        """Connect to a VPN provider using stored credentials.

        Args:
            provider_id: VPN provider ID.
            config: Optional connection configuration.

        Returns:
            VpnStatus with initial connection state.
        """
        body: dict[str, Any] = {"providerId": provider_id}
        if config:
            body["config"] = config
        resp = self._request("POST", "/connect", body)
        return VpnStatus.from_dict(resp.get("data", resp))

    def disconnect(self, provider_id: str) -> dict[str, Any]:
        """Disconnect from a VPN provider.

        Args:
            provider_id: VPN provider ID to disconnect.

        Returns:
            dict with operation result.
        """
        resp = self._request("POST", "/disconnect", {"providerId": provider_id})
        return resp.get("data", resp)

    def get_status(self, provider_id: str) -> VpnStatus:
        """Get current VPN connection status.

        Args:
            provider_id: VPN provider ID.

        Returns:
            VpnStatus with current connection state.
        """
        resp = self._request("GET", f"/status/{provider_id}")
        return VpnStatus.from_dict(resp.get("data", resp))

    def connect_and_wait(
        self,
        provider_id: str,
        config: Optional[dict[str, Any]] = None,
        poll_interval: float = 2.0,
        max_wait: float = 60.0,
    ) -> VpnStatus:
        """Connect to VPN and poll until connected or timeout.

        Args:
            provider_id: VPN provider ID.
            config: Optional connection configuration.
            poll_interval: Seconds between status checks (default 2.0).
            max_wait: Maximum seconds to wait for connection (default 60.0).

        Returns:
            VpnStatus with connected=True.

        Raises:
            VpnApiError: If connection fails or times out.
        """
        self.connect(provider_id, config)
        start = time.monotonic()
        while time.monotonic() - start < max_wait:
            time.sleep(poll_interval)
            status = self.get_status(provider_id)
            if status.connected:
                return status
            if status.status in ("error", "failed"):
                raise VpnApiError(
                    f"VPN connection to {provider_id} failed: {status.status}", 0, status
                )
        raise VpnApiError(
            f"VPN connection to {provider_id} timed out after {max_wait}s", 0
        )

    # =========================================================================
    # ROUTING + DNS
    # =========================================================================

    def add_route(self, provider_id: str, cidr: str) -> dict[str, Any]:
        """Add a CIDR route through the VPN tunnel.

        Args:
            provider_id: Active VPN provider ID.
            cidr: CIDR notation for the route (e.g. "10.0.0.0/8").

        Returns:
            dict with operation result.
        """
        resp = self._request("POST", "/routes", {"providerId": provider_id, "cidr": cidr})
        return resp.get("data", resp)

    def configure_dns(self, provider_id: str, servers: list[str]) -> dict[str, Any]:
        """Configure DNS servers for the VPN tunnel.

        Args:
            provider_id: Active VPN provider ID.
            servers: List of DNS server IP addresses.

        Returns:
            dict with operation result.
        """
        resp = self._request("POST", "/dns", {"providerId": provider_id, "servers": servers})
        return resp.get("data", resp)

    # =========================================================================
    # CONNECTIONS
    # =========================================================================

    def list_connections(self) -> dict[str, Any]:
        """List all active VPN connections for the tenant.

        Returns:
            dict with keys: connections (list), total (int)
        """
        resp = self._request("GET", "/connections")
        return resp.get("data", resp)

    def test_reachability(
        self,
        provider_id: str,
        target: str,
        port: Optional[int] = None,
        timeout_ms: int = 5000,
    ) -> dict[str, Any]:
        """Test whether a host is reachable through an active VPN tunnel.

        Useful to verify VPN routing before starting a pentest.

        Args:
            provider_id: Active VPN provider ID.
            target: Hostname or IP to probe.
            port: Optional TCP port to probe (default: ICMP ping).
            timeout_ms: Probe timeout in milliseconds.

        Returns:
            dict with keys: reachable, latencyMs, target, resolvedIp, error
        """
        body: dict[str, Any] = {
            "providerId": provider_id,
            "target": target,
            "timeoutMs": timeout_ms,
        }
        if port is not None:
            body["port"] = port
        resp = self._request("POST", "/reachability", body)
        return resp.get("data", resp)

    # =========================================================================
    # ROUTES
    # =========================================================================

    def list_routes(self, provider_id: str) -> dict[str, Any]:
        """List all active CIDR routes for a VPN connection.

        Args:
            provider_id: Active VPN provider ID.

        Returns:
            dict with keys: providerId, routes (list[{cidr, addedAt, description}])
        """
        resp = self._request("GET", f"/routes/{provider_id}")
        return resp.get("data", resp)

    def remove_route(self, provider_id: str, cidr: str) -> dict[str, Any]:
        """Remove a specific CIDR route from the VPN tunnel.

        Args:
            provider_id: Active VPN provider ID.
            cidr: CIDR notation of the route to remove (e.g. "10.0.0.0/8").

        Returns:
            dict with operation result.
        """
        resp = self._request("DELETE", "/routes", {"providerId": provider_id, "cidr": cidr})
        return resp.get("data", resp)

    # =========================================================================
    # HEALTH
    # =========================================================================

    def get_health(self) -> dict[str, Any]:
        """Check VPN service health and active tunnel count.

        Returns:
            dict with keys: status ("ok"|"degraded"|"error"), activeTunnels,
            supportedProviders, message
        """
        resp = self._request("GET", "/health")
        return resp.get("data", resp)

    # =========================================================================
    # TAILSCALE
    # =========================================================================

    def create_tailscale_auth_key(
        self,
        ephemeral: bool = True,
        reusable: bool = False,
        tags: Optional[list[str]] = None,
        description: str = "Cloy agent key",
    ) -> dict[str, Any]:
        """Create a Tailscale auth key for provisioning new agent nodes.

        Args:
            ephemeral: Whether the auth key is ephemeral (default True).
            reusable: Whether the auth key can be used multiple times.
            tags: Optional Tailscale ACL tags to apply.
            description: Human-readable description for the key.

        Returns:
            dict with the created auth key details.
        """
        body: dict[str, Any] = {
            "ephemeral": ephemeral,
            "reusable": reusable,
            "description": description,
        }
        if tags:
            body["tags"] = tags
        resp = self._request("POST", "/tailscale/auth-key", body)
        return resp.get("data", resp)
