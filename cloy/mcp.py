"""
McpClient — Model Context Protocol (MCP) Server Management

Provides access to the MCP server catalog and manages connections
to MCP servers that extend AI agent capabilities with external tools
(databases, APIs, file systems, browser automation, etc.).

Usage:
    from cloy import McpClient, McpApiError
    client = McpClient(bearer_token="eyJ...")
    catalog = client.list_catalog()
    conn = client.connect("postgres-mcp", "PostgreSQL", "npx:-y,@modelcontextprotocol/server-postgres", config={"connectionString": "..."})

Note:
    Base URL: /api/v1/integrations/mcp-servers
    Auth:     Authorization: Bearer <token>
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

import time

import httpx
from typing import Any, Callable, Optional, cast

from .auth import assert_rest_credential, build_auth_headers
from .constants import (
    DEFAULT_BASE_URL,
    DEFAULT_TIMEOUT,
    SDK_HEADERS,
)
from .http_utils import (
    build_request_headers,
    parse_response_json,
    request_with_retries,
)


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
        conn = client.connect("postgres-mcp", "PostgreSQL", "npx:-y,@modelcontextprotocol/server-postgres", config={"connectionString": "..."})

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
                **SDK_HEADERS,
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
        assert_rest_credential(bearer_token=token)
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
        prefix: str = "/api/v1/integrations/mcp-servers",
    ) -> Any:
        url = f"{prefix}{path}"
        extra_headers, req_id = build_request_headers(method)
        self._last_request_id = req_id

        if self._on_request:
            self._on_request(method, path, extra_headers)
        start = time.monotonic()

        resp = request_with_retries(
            self._http,
            method,
            url,
            json_body=body,
            params=params,
            headers=extra_headers,
            error_factory=McpApiError,
        )

        data = parse_response_json(resp, error_factory=McpApiError)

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
        return cast(dict[str, Any], self._request("GET", "/catalog", params=params))

    def list_categories(self) -> dict[str, Any]:
        """List all MCP server categories.

        Returns:
            dict with key: categories (list[str])
        """
        return cast(dict[str, Any], self._request("GET", "/categories"))

    # =========================================================================
    # CONNECTIONS
    # =========================================================================

    def list_connections(self) -> dict[str, Any]:
        """List all MCP servers connected by the tenant.

        Returns:
            dict with keys: connections (list), total (int)
        """
        return cast(dict[str, Any], self._request("GET", ""))

    def connect(
        self,
        server_id: str,
        server_name: str,
        server_url: str,
        config: Optional[dict[str, Any]] = None,
        credentials: Optional[dict[str, str]] = None,
    ) -> dict[str, Any]:
        """Connect to an MCP server from the catalog.

        The server will be provisioned and made available to AI agents.

        Args:
            server_id: Catalog server ID (or ``"custom"``).
            server_name: Display name for the connection.
            server_url: MCP server URL or ``npx:`` command — take it from the
                catalog entry's ``serverUrl`` field.
            config: Optional additional configuration.
            credentials: Optional credential key-value pairs (encrypted at rest).

        Returns:
            dict with the connection details.
        """
        body: dict[str, Any] = {
            "serverId": server_id,
            "serverName": server_name,
            "serverUrl": server_url,
        }
        if credentials:
            body["credentials"] = credentials
        if config:
            body["config"] = config
        return cast(dict[str, Any], self._request("POST", "", body))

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
        return cast(dict[str, Any], self._request("POST", f"/{connection_id}/test"))

    # =========================================================================
    # GATEWAY CREDENTIALS AND OAUTH (/api/v1/gateway/mcp, needs gateway:admin)
    # =========================================================================

    _GATEWAY_MCP = "/api/v1/gateway/mcp"

    def vault_credential(
        self,
        connection_id: str,
        principal_kind: str,
        principal_id: str,
        credential_fields: dict[str, str],
        ttl_seconds: Optional[int] = None,
    ) -> dict[str, Any]:
        """Vault an API-key credential so the Gateway can send it to a connected MCP server.

        Args:
            connection_id: ID of the connected MCP server (from ``list_connections``).
            principal_kind: ``"gateway_key"`` (calls made with one gateway key) or ``"agent"``.
            principal_id: UUID of that gateway key or agent.
            credential_fields: For example ``{"api_key": "..."}``. Stored encrypted, never returned.
            ttl_seconds: Optional lifetime; the server applies its own maximum.

        Returns:
            Credential metadata (no material).
        """
        if principal_kind not in ("gateway_key", "agent"):
            raise ValueError("principal_kind must be 'gateway_key' or 'agent'")
        body: dict[str, Any] = {
            "connectionId": connection_id,
            "principalKind": principal_kind,
            "principalId": principal_id,
            "credentialFields": credential_fields,
        }
        if ttl_seconds:
            body["ttlSeconds"] = ttl_seconds
        return cast(dict[str, Any], self._request("POST", "/credentials", body, prefix=self._GATEWAY_MCP))

    def list_credentials(self) -> dict[str, Any]:
        """List vaulted credential metadata for the tenant (keys: credentials, total)."""
        return cast(dict[str, Any], self._request("GET", "/credentials", prefix=self._GATEWAY_MCP))

    def revoke_credential(self, credential_id: str) -> dict[str, Any]:
        """Revoke one vaulted credential; the Gateway stops sending it at once."""
        return cast(dict[str, Any], self._request("DELETE", f"/credentials/{credential_id}", prefix=self._GATEWAY_MCP))

    def start_oauth(self, connection_id: str, provider_config: dict[str, Any]) -> dict[str, Any]:
        """Start an OAuth grant for a connected MCP server.

        Args:
            connection_id: ID of the connected MCP server.
            provider_config: ``authorizeEndpoint``, ``tokenEndpoint``, ``clientId``, ``redirectUri``,
                ``scopes`` and optional ``clientSecret`` / ``resource``.

        Returns:
            dict with ``authorizeUrl`` (open it in a browser), ``state`` and ``expiresAt``.
        """
        body = {"connectionId": connection_id, "providerConfig": provider_config}
        return cast(dict[str, Any], self._request("POST", "/oauth/authorize", body, prefix=self._GATEWAY_MCP))

    def refresh_oauth(self, connection_id: str) -> dict[str, Any]:
        """Refresh the vaulted OAuth grant of one connection."""
        return cast(
            dict[str, Any],
            self._request("POST", "/oauth/refresh", {"connectionId": connection_id}, prefix=self._GATEWAY_MCP),
        )

    def revoke_oauth(self, connection_id: str) -> dict[str, Any]:
        """Revoke the vaulted OAuth grant of one connection."""
        return cast(
            dict[str, Any],
            self._request("POST", "/oauth/revoke", {"connectionId": connection_id}, prefix=self._GATEWAY_MCP),
        )
