"""
McpSessionClient — External Coding Agent Session Snapshots

Reads and writes MCP session snapshots at ``/api/v1/integrations/mcp-session``
for external coding agent context convergence.

Usage:
    from cloy import McpSessionClient
    client = McpSessionClient(bearer_token="eyJ...")
    snapshot = client.get_snapshot()
    client.upsert_snapshot({"sessionId": "sess_1", "filesChanged": []})

Note:
    Base URL: /api/v1/integrations/mcp-session
    Auth:     Authorization: Bearer <JWT>
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Any, Callable, Optional

import httpx

from .auth import build_auth_headers
from .exceptions import CloyApiError

DEFAULT_BASE_URL = "https://api.clovinsec.com"
DEFAULT_TIMEOUT = 30.0
_RETRY_STATUSES = {429, 503, 502, 504}
_MAX_RETRIES = 3
_RETRY_BASE_DELAY = 1.0
_IDEMPOTENT_METHODS = {"POST", "PUT", "PATCH"}


class McpSessionClient:
    """Sync client for MCP session snapshot endpoints.

    Usage:
        client = McpSessionClient(bearer_token="eyJ...")
        snapshot = client.get_snapshot()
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
        """Initialize the McpSessionClient.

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
            headers={**auth_headers, "User-Agent": "cloy-sdk-python/2.0.0"},
            timeout=self._timeout,
        )

    @property
    def last_request_id(self) -> str:
        """Request ID of the most recent API call."""
        return self._last_request_id

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._http.close()

    def __enter__(self) -> "McpSessionClient":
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
        url = f"/api/v1/integrations/mcp-session{path}"
        req_id = secrets.token_urlsafe(16)
        extra_headers: dict[str, str] = {"X-Cloy-Request-Id": req_id}
        self._last_request_id = req_id
        if method in _IDEMPOTENT_METHODS:
            extra_headers["Idempotency-Key"] = secrets.token_urlsafe(24)

        if self._on_request:
            self._on_request(method, path, extra_headers)
        start = time.monotonic()
        delay = _RETRY_BASE_DELAY
        last_exc: Exception = CloyApiError("No attempts made", 0)

        for attempt in range(_MAX_RETRIES + 1):
            try:
                resp = self._http.request(method, url, json=body, params=params, headers=extra_headers)
            except httpx.TimeoutException as e:
                raise CloyApiError(f"Request timed out: {e}", 0) from e
            except httpx.RequestError as e:
                raise CloyApiError(f"Network error: {e}", 0) from e

            if resp.status_code not in _RETRY_STATUSES:
                break
            if attempt == _MAX_RETRIES:
                last_exc = CloyApiError(f"Server error after {_MAX_RETRIES} retries", resp.status_code, {})
                break
            retry_after = resp.headers.get("Retry-After", "")
            try:
                delay = float(retry_after)
            except (ValueError, TypeError):
                delay = min(delay * 2, 60.0)
            time.sleep(delay)
        else:
            raise last_exc

        try:
            data = resp.json()
        except (json.JSONDecodeError, ValueError) as exc:
            raise CloyApiError(
                f"Invalid JSON response: {exc}",
                resp.status_code,
                {"raw": (resp.text or "")[:500]},
            ) from exc

        if self._on_response:
            self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)

        if resp.is_error:
            msg = data.get("detail") or data.get("message") or resp.reason_phrase
            raise CloyApiError.from_response(str(msg), resp.status_code, data)

        return data.get("data", data)

    def get_snapshot(self) -> dict[str, Any]:
        """Get the latest MCP session snapshot for the authenticated user.

        Returns:
            Snapshot dict or empty payload when none exists.
        """
        return self._request("GET", "/snapshot")

    def upsert_snapshot(self, body: dict[str, Any]) -> dict[str, Any]:
        """Upsert an MCP session snapshot.

        Args:
            body: Snapshot payload (sessionId, filesChanged, commands, errors).

        Returns:
            Upsert result dict.
        """
        return self._request("POST", "/snapshot", body)
