"""
FindingRoutesClient — Finding Routing Rules Management

Manages finding routing rules that control where security findings are
automatically forwarded (Jira, Slack, PagerDuty, email, etc.) based on
severity, type, and persona filters.

Usage:
    from cloy import FindingRoutesClient, FindingRoutesApiError
    client = FindingRoutesClient(bearer_token="eyJ...")
    routes = client.list_routes()
    route = client.create_route(name="Critical → Slack", destination="slack", ...)

Note:
    Base URL: /api/v1/finding-routes
    Auth:     Authorization: Bearer <token>
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

import secrets
import time

import httpx
from typing import Any, Callable, Optional

from .auth import build_auth_headers
from .constants import (
    DEFAULT_BASE_URL,
    DEFAULT_TIMEOUT,
    IDEMPOTENT_METHODS,
    MAX_RETRIES,
    RETRY_BASE_DELAY,
    RETRY_STATUSES,
    USER_AGENT,
)
from .http_utils import parse_response_json


class FindingRoutesApiError(Exception):
    """Raised when the finding routes API returns an error response.

    Args:
        message: Human-readable error description.
        status_code: HTTP status code (0 if network/unknown error).
        body: Optional parsed response body for context.

    Example:
        >>> raise FindingRoutesApiError("Route not found", 404)
    """

    def __init__(self, message: str, status_code: int = 0, body: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body

    def __repr__(self) -> str:
        return f"FindingRoutesApiError({self.status_code}: {self})"


class FindingRoutesClient:
    """Sync client for the finding routes API.

    Manages automated routing rules that forward security findings to
    external systems based on configurable severity and type filters.

    Usage:
        client = FindingRoutesClient(bearer_token="ey...")
        routes = client.list_routes()

    Note:
        All POST requests include an Idempotency-Key header
        to prevent duplicate execution on network retry.
    """

    def __init__(
        self,
        bearer_token: str,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        on_request: Optional[Callable[[str, str, dict[str, str]], None]] = None,
        on_response: Optional[Callable[[str, str, int, float, str], None]] = None,
    ) -> None:
        """Initialize the FindingRoutesClient.

        Args:
            bearer_token: JWT bearer token for authentication.
            base_url: Base URL for the Cloy API. Defaults to
                ``https://api.clovinsec.com``.
            timeout: HTTP request timeout in seconds (default 30.0).
            on_request: Optional callback ``(method, path, headers)`` called before
                each request.
            on_response: Optional callback ``(method, path, status, duration, request_id)``
                called after each response.

        Raises:
            ValueError: If bearer_token is not provided.
        """
        if not bearer_token:
            raise ValueError("bearer_token is required")
        self._token = bearer_token
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._on_request = on_request
        self._on_response = on_response
        self._last_request_id: str = ""
        self._http = httpx.Client(
            base_url=self._base,
            headers={
                **build_auth_headers(bearer_token=self._token),
                "User-Agent": USER_AGENT,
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
        self._token = token
        self._http.headers.update(build_auth_headers(bearer_token=token))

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
        url = f"/api/v1/finding-routes{path}"
        req_id = secrets.token_urlsafe(16)
        extra_headers: dict[str, str] = {
            "X-Cloy-Request-Id": req_id,
        }
        self._last_request_id = req_id
        if method in IDEMPOTENT_METHODS:
            extra_headers["Idempotency-Key"] = secrets.token_urlsafe(24)

        if self._on_request:
            self._on_request(method, path, extra_headers)
        start = time.monotonic()

        delay = RETRY_BASE_DELAY
        last_exc: Exception = FindingRoutesApiError("No attempts made", 0)
        for attempt in range(MAX_RETRIES + 1):
            try:
                resp = self._http.request(method, url, json=body, params=params, headers=extra_headers)
            except httpx.TimeoutException as e:
                raise FindingRoutesApiError(f"Request timed out: {e}", 0) from e
            except httpx.RequestError as e:
                raise FindingRoutesApiError(f"Network error: {e}", 0) from e

            if resp.status_code not in RETRY_STATUSES:
                break

            if attempt == MAX_RETRIES:
                last_exc = FindingRoutesApiError(f"Server error after {MAX_RETRIES} retries", resp.status_code, {})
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

        data = parse_response_json(resp, error_factory=FindingRoutesApiError)

        if self._on_response:
            self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)

        if resp.is_error:
            msg = data.get("detail") or data.get("message") or resp.reason_phrase
            raise FindingRoutesApiError(msg, resp.status_code, data)

        return data.get("data", data)

    # =========================================================================
    # ROUTES
    # =========================================================================

    def list_routes(self) -> dict[str, Any]:
        """List all finding routes for the tenant.

        Returns:
            dict with keys: routes (list), total (int)
        """
        return self._request("GET", "")

    def create_route(
        self,
        name: str,
        destination: str,
        destination_config: dict[str, Any],
        filters: Optional[dict[str, Any]] = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Create a new finding route.

        Args:
            name: Human-readable route name.
            destination: Destination type (e.g. "jira", "slack", "pagerduty").
            destination_config: Destination-specific credentials and settings.
            filters: Optional dict with keys like ``severities``, ``types``,
                ``personas``, ``minCvss``.
            enabled: Whether the route is active.

        Returns:
            dict with the created route details.
        """
        body: dict[str, Any] = {
            "name": name,
            "destination": destination,
            "destinationConfig": destination_config,
            "enabled": enabled,
        }
        if filters:
            body["filters"] = filters
        return self._request("POST", "", body)

    def get_route(self, route_id: str) -> dict[str, Any]:
        """Get a specific finding route by ID.

        Args:
            route_id: ID of the route to retrieve.

        Returns:
            dict with route details.
        """
        return self._request("GET", f"/{route_id}")

    def update_route(
        self,
        route_id: str,
        **updates: Any,
    ) -> dict[str, Any]:
        """Update fields of an existing finding route.

        Args:
            route_id: ID of the route to update.
            **updates: Field names and new values (e.g. enabled=True, filters=...).

        Returns:
            dict with updated route details.
        """
        body = {k: v for k, v in updates.items() if v is not None}
        return self._request("PATCH", f"/{route_id}", body)

    def delete_route(self, route_id: str) -> None:
        """Delete a finding route.

        Args:
            route_id: ID of the route to delete.
        """
        self._request("DELETE", f"/{route_id}")

    def test_route(
        self,
        route_id: str,
        sample_finding: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Test a route by sending a sample finding payload.

        Args:
            route_id: ID of the route to test.
            sample_finding: Optional sample finding payload. If not provided,
                a default sample is used.

        Returns:
            dict with keys: success (bool), response, error
        """
        body: dict[str, Any] = {"routeId": route_id}
        if sample_finding:
            body["sampleFinding"] = sample_finding
        return self._request("POST", "/test", body)
