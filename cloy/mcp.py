"""
McpClient — Model Context Protocol (MCP) Server Management

Provides access to the MCP server catalog and manages connections
to MCP servers that extend AI agent capabilities with external tools
(databases, APIs, file systems, browser automation, etc.).

Usage:
    from cloy import McpClient, McpApiError
    client = McpClient(bearer_token="eyJ...")
    catalog = client.list_catalog()
    conn = client.connect("postgres-mcp", {"connectionString": "..."})

Note:
    Base URL: /api/v1/integrations/mcp-servers
    Auth:     Authorization: Bearer <token>
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

import secrets
import time
from typing import Any, Callable, Optional

import httpx

from .auth import build_auth_headers

DEFAULT_BASE_URL = "https://api.clovinsec.com"
DEFAULT_TIMEOUT = 30.0

_RETRY_STATUSES = {429, 503, 502, 504}
_MAX_RETRIES = 3
_RETRY_BASE_DELAY = 1.0
_IDEMPOTENT_METHODS = {"POST", "PUT", "PATCH"}

class McpApiError(Exception):
    """Raised when the MCP servers API returns an error response.

    Args:
        message: Human-readable error description.
        status_code: HTTP status code (0 if network/unknown error).
        body: Optional parsed response body for context.

    Example:
        >>> raise McpApiError("Connection failed", 400, {"detail": "Invalid config"})
    """

    def __init__(self, message: str, status_code: int = 0, body: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body

    def __repr__(self) -> str:
        return f"McpApiError({self.status_code}: {self})"


class McpClient:
    """Sync client for the MCP servers API.

    Provides access to the MCP server catalog for discovering available
    servers, and managing connections to external tool servers.

    Usage:
        client = McpClient(bearer_token="ey...")
        catalog = client.list_catalog()
        conn = client.connect("postgres-mcp", {"connectionString": "..."})

    Note:
        All POST requests include an Idempotency-Key header
        to prevent duplicate execution on network retry.
    """

    def __init__(
        self,
        bearer_token: str | None = None,
        api_key: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        on_request: Optional[Callable[[str, str, dict[str, str]], None]] = None,
        on_response: Optional[Callable[[str, str, int, float, str], None]] = None,
    ) -> None:
        """Initialize the McpClient.

        Args:
            bearer_token: JWT bearer token for authentication.
            api_key: Cloy pipeline API key (``cloy_sk_*``) as an alternative.
            base_url: Base URL for the Cloy API. Defaults to
                ``https://api.clovinsec.com``.
            timeout: HTTP request timeout in seconds (default 30.0).
            on_request: Optional callback ``(method, path, headers)`` called before
                each request.
            on_response: Optional callback ``(method, path, status, duration, request_id)``
                called after each response.

        Raises:
            ValueError: If neither bearer_token nor api_key is provided.
        """
        if not bearer_token and not api_key:
            raise ValueError("bearer_token or api_key is required")
        self._api_key = api_key
        self._bearer_token = bearer_token
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._on_request = on_request
        self._on_response = on_response
        self._last_request_id: str = ""
        auth_headers = build_auth_headers(api_key=self._api_key, bearer_token=self._bearer_token)
        self._http = httpx.Client(
            base_url=self._base,
            headers={
                **auth_headers,
                "Content-Type": "application/json",
                "User-Agent": "cloy-sdk-python/2.0.0",
            },
            timeout=self._timeout,
        )

    @property
    def last_request_id(self) -> str:
        """Request ID of the most recent API call."""
        return self._last_request_id

    def set_token(self, token: str) -> None:
        """Update the bearer token used for API authentication.

        Args:
            token: New bearer token to use for subsequent requests.
        """
        self._bearer_token = token
        self._api_key = None
        self._http.headers["Authorization"] = f"Bearer {token}"

    def close(self) -> None:
        """Close the underlying httpx client and release resources."""
        self._http.close()

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Any] = None,
        params: Optional[dict[str, str]] = None,
    ) -> Any:
        url = f"/api/v1/integrations/mcp-servers{path}"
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
        last_exc: Exception = McpApiError("No attempts made", 0)
        for attempt in range(_MAX_RETRIES + 1):
            try:
                resp = self._http.request(method, url, json=body, params=params, headers=extra_headers)
            except httpx.TimeoutException as e:
                raise McpApiError(f"Request timed out: {e}", 0) from e
            except httpx.RequestError as e:
                raise McpApiError(f"Network error: {e}", 0) from e

            if resp.status_code not in _RETRY_STATUSES:
                break

            if attempt == _MAX_RETRIES:
                last_exc = McpApiError(f"Server error after {_MAX_RETRIES} retries", resp.status_code, {})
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
        except Exception:
            data = {}

        if self._on_response:
            self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)

        if resp.is_error:
            msg = data.get("detail") or data.get("message") or resp.reason_phrase
            raise McpApiError(msg, resp.status_code, data)

        return data.get("data", data)

    # =========================================================================
    # CATALOG
    # =========================================================================

    def list_catalog(
        self,
        category: Optional[str] = None,
        search: Optional[str] = None,
    ) -> dict[str, Any]:
        """List all available MCP servers from the platform catalog.

        Args:
            category: Filter servers by category (e.g. "database", "browser").
            search: Free-text search against server names and descriptions.

        Returns:
            dict with keys: servers (list), total (int)
        """
        params: dict[str, str] = {}
        if category:
            params["category"] = category
        if search:
            params["search"] = search
        return self._request("GET", "/catalog", params=params)

    def list_categories(self) -> dict[str, Any]:
        """List all MCP server categories.

        Returns:
            dict with key: categories (list[str])
        """
        return self._request("GET", "/categories")

    # =========================================================================
    # CONNECTIONS
    # =========================================================================

    def list_connections(self) -> dict[str, Any]:
        """List all MCP servers connected by the tenant.

        Returns:
            dict with keys: connections (list), total (int)
        """
        return self._request("GET", "")

    def connect(
        self,
        server_id: str,
        config: dict[str, Any],
        name: Optional[str] = None,
    ) -> dict[str, Any]:
        """Connect to an MCP server from the catalog.

        The server will be provisioned and made available to AI agents.

        Args:
            server_id: Catalog server ID.
            config: Server-specific configuration (API keys, endpoints, etc.).
            name: Optional custom display name for this connection.

        Returns:
            dict with the connection details.
        """
        body: dict[str, Any] = {"serverId": server_id, "config": config}
        if name:
            body["name"] = name
        return self._request("POST", "", body)

    def disconnect(self, connection_id: str) -> None:
        """Disconnect and remove an MCP server connection.

        Args:
            connection_id: ID of the connection to remove.
        """
        self._request("DELETE", f"/{connection_id}")

    def test_connection(self, connection_id: str) -> dict[str, Any]:
        """Test connectivity to a connected MCP server.

        Args:
            connection_id: ID of the connection to test.

        Returns:
            dict with keys: success (bool), latencyMs, capabilities, error
        """
        return self._request("POST", f"/{connection_id}/test")
