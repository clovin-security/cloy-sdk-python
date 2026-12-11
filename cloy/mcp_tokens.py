"""
McpTokensClient — MCP Token Management API

Manages MCP protocol tokens (``cloy_mcp_*``) including enablement, scopes,
CRUD, rotation, and bulk revocation.

Usage:
    from cloy import McpTokensClient
    client = McpTokensClient(bearer_token="eyJ...")
    status = client.get_enabled()
    token = client.create_token(name="CI", scopes=["tools:read"])

Note:
    Base URL: /api/v1/integrations/mcp-tokens
    Auth:     Authorization: Bearer <JWT>
"""

from __future__ import annotations

import time
from typing import Any, Callable, Optional, cast

import httpx

from .auth import build_auth_headers
from .constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, SDK_HEADERS
from .exceptions import CloyApiError
from .http_utils import (
    build_request_headers,
    parse_response_json,
    request_with_retries,
)


class McpTokensClient:
    """Sync client for MCP token management endpoints.

    Usage:
        client = McpTokensClient(bearer_token="eyJ...")
        tokens = client.list_tokens()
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
        """Initialize the McpTokensClient.

        Args:
            bearer_token: JWT bearer token for authentication.
            api_key: Optional pipeline API key alternative.
            base_url: Cloy API base URL.
            timeout: HTTP timeout in seconds.
            on_request: Optional pre-request callback.
            on_response: Optional post-response callback.

        Raises:
            ValueError: If neither bearer_token nor api_key is provided.
        """
        if not bearer_token and not api_key:
            raise ValueError("bearer_token or api_key is required")
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._on_request = on_request
        self._on_response = on_response
        self._last_request_id = ""
        auth_headers = build_auth_headers(api_key=api_key, bearer_token=bearer_token)
        self._http = httpx.Client(
            base_url=self._base,
            headers={**auth_headers, **SDK_HEADERS},
            timeout=self._timeout,
        )

    @property
    def last_request_id(self) -> str:
        """Request ID of the most recent API call."""
        return self._last_request_id

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._http.close()

    def __enter__(self) -> "McpTokensClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Any] = None,
        params: Optional[dict[str, str]] = None,
    ) -> Any:
        url = f"/api/v1/integrations/mcp-tokens{path}"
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
            error_factory=CloyApiError,
        )

        data = parse_response_json(resp, error_factory=CloyApiError)

        if self._on_response:
            self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)

        if resp.is_error:
            msg = data.get("detail") or data.get("message") or resp.reason_phrase
            raise CloyApiError.from_response(str(msg), resp.status_code, data)

        return data.get("data", data)

    def get_enabled(self) -> dict[str, Any]:
        """Get whether MCP is enabled for the tenant.

        Returns:
            dict with MCP enablement status.
        """
        return cast(dict[str, Any], self._request("GET", "/enabled"))

    def set_enabled(self, enabled: bool) -> dict[str, Any]:
        """Enable or disable MCP for the tenant.

        Args:
            enabled: True to enable MCP, False to disable.

        Returns:
            Updated MCP status dict.
        """
        return cast(dict[str, Any], self._request("PUT", "/enabled", {"enabled": enabled}))

    def list_scopes(self) -> dict[str, Any]:
        """List valid MCP token scopes.

        Returns:
            dict with available scope definitions.
        """
        return cast(dict[str, Any], self._request("GET", "/scopes"))

    def list_tokens(self) -> dict[str, Any]:
        """List MCP tokens for the tenant.

        Returns:
            dict with token metadata (secrets are not returned).
        """
        return cast(dict[str, Any], self._request("GET", ""))

    def get_token(self, token_id: str) -> dict[str, Any]:
        """Get a single MCP token by ID.

        Args:
            token_id: Token identifier.

        Returns:
            Token metadata dict.
        """
        return cast(dict[str, Any], self._request("GET", f"/{token_id}"))

    def create_token(
        self,
        name: str,
        scopes: list[str],
        *,
        environment: str = "production",
        rate_limit: int = 1000,
        daily_limit: int = 10000,
        expires_in_days: Optional[int] = None,
    ) -> dict[str, Any]:
        """Create a new MCP token.

        Args:
            name: Human-readable token name.
            scopes: List of MCP scopes to grant.
            environment: ``production``, ``staging``, or ``development``.
            rate_limit: Per-minute rate limit.
            daily_limit: Daily request limit.
            expires_in_days: Optional expiration in days.

        Returns:
            dict including the raw token (shown once).
        """
        body: dict[str, Any] = {
            "name": name,
            "scopes": scopes,
            "environment": environment,
            "rateLimit": rate_limit,
            "dailyLimit": daily_limit,
        }
        if expires_in_days is not None:
            body["expiresInDays"] = expires_in_days
        return cast(dict[str, Any], self._request("POST", "", body))

    def revoke_token(self, token_id: str) -> dict[str, Any]:
        """Revoke a single MCP token.

        Args:
            token_id: Token identifier.

        Returns:
            Revocation result dict.
        """
        return cast(dict[str, Any], self._request("DELETE", f"/{token_id}"))

    def rotate_token(self, token_id: str) -> dict[str, Any]:
        """Rotate an MCP token (revoke old, issue new secret).

        Args:
            token_id: Token identifier.

        Returns:
            dict with the new token secret (shown once).
        """
        return cast(dict[str, Any], self._request("POST", f"/{token_id}/rotate"))

    def revoke_all(self) -> dict[str, Any]:
        """Revoke all active MCP tokens for the tenant.

        Returns:
            Bulk revocation result dict.
        """
        return cast(dict[str, Any], self._request("POST", "/revoke-all"))
