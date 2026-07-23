"""
WebhooksClient — Platform-Level Webhook Management

Manages tenant-level webhook subscriptions that fire on platform events
(findings created, scans started/completed, alerts triggered, etc.).
Note: Pipeline-specific webhooks are managed via CloyClient.

Usage:
    from cloy import WebhooksClient, WebhooksApiError
    client = WebhooksClient(bearer_token="eyJ...")
    hooks = client.list_webhooks()
    hook = client.create_webhook(name="...", url="...", events=["finding.created"])

Note:
    Base URL: /api/v1/webhooks
    Auth:     Authorization: Bearer <token>
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Any, Callable, Optional

import httpx

from .auth import build_auth_headers
from .middleware import validate_target

DEFAULT_BASE_URL = "https://api.clovinsec.com"
DEFAULT_TIMEOUT = 30.0

_RETRY_STATUSES = {429, 503, 502, 504}
_MAX_RETRIES = 3
_RETRY_BASE_DELAY = 1.0
_IDEMPOTENT_METHODS = {"POST", "PUT", "PATCH"}


class WebhooksApiError(Exception):
    """Raised when the webhooks API returns an error response.

    Args:
        message: Human-readable error description.
        status_code: HTTP status code (0 if network/unknown error).
        body: Optional parsed response body for context.

    Example:
        >>> raise WebhooksApiError("Not found", 404)
    """

    def __init__(self, message: str, status_code: int = 0, body: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body

    def __repr__(self) -> str:
        return f"WebhooksApiError({self.status_code}: {self})"


class WebhooksClient:
    """Sync client for the webhooks API.

    Manages platform-level webhook subscriptions that deliver event
    notifications to external endpoints.

    Usage:
        client = WebhooksClient(bearer_token="ey...")
        hooks = client.list_webhooks()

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
        """Initialize the WebhooksClient.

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

    def __enter__(self) -> "WebhooksClient":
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
        url = f"/api/v1/webhooks{path}"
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
        last_exc: Exception = WebhooksApiError("No attempts made", 0)
        for attempt in range(_MAX_RETRIES + 1):
            try:
                resp = self._http.request(method, url, json=body, params=params, headers=extra_headers)
            except httpx.TimeoutException as e:
                raise WebhooksApiError(f"Request timed out: {e}", 0) from e
            except httpx.RequestError as e:
                raise WebhooksApiError(f"Network error: {e}", 0) from e

            if resp.status_code not in _RETRY_STATUSES:
                break

            if attempt == _MAX_RETRIES:
                last_exc = WebhooksApiError(f"Server error after {_MAX_RETRIES} retries", resp.status_code, {})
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
            raise WebhooksApiError(
                f"Invalid JSON response: {exc}",
                resp.status_code,
                {"raw": (resp.text or "")[:500]},
            ) from exc

        if self._on_response:
            self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)

        if resp.is_error:
            msg = data.get("detail") or data.get("message") or resp.reason_phrase
            raise WebhooksApiError(msg, resp.status_code, data)

        return data.get("data", data)

    # =========================================================================
    # WEBHOOKS
    # =========================================================================

    def list_webhooks(self) -> dict[str, Any]:
        """List all webhooks registered for the tenant.

        Returns:
            dict with keys: webhooks (list), total (int)
        """
        return self._request("GET", "")

    def create_webhook(
        self,
        name: str,
        url: str,
        events: list[str],
        secret: Optional[str] = None,
        enabled: bool = True,
    ) -> dict[str, Any]:
        """Create a new webhook subscription.

        Args:
            name: Human-readable webhook name.
            url: Target URL to POST events to.
            events: Event types to subscribe to
                    (e.g. "finding.created", "scan.completed").
            secret: Optional HMAC signing secret for payload verification.
            enabled: Whether the webhook is active.

        Returns:
            dict with the created webhook details.

        Raises:
            ValueError: If the webhook URL is invalid or unsafe.
        """
        if not validate_target(url):
            raise ValueError(f"Invalid webhook URL: {url}")
        body: dict[str, Any] = {
            "name": name,
            "url": url,
            "events": events,
            "enabled": enabled,
        }
        if secret:
            body["secret"] = secret
        return self._request("POST", "", body)

    def delete_webhook(self, webhook_id: str) -> None:
        """Delete a webhook by ID.

        Args:
            webhook_id: ID of the webhook to delete.
        """
        self._request("DELETE", f"/{webhook_id}")

    def list_events(
        self,
        webhook_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List recent delivery events for webhooks.

        Args:
            webhook_id: Filter to a specific webhook.
            status: One of "delivered", "failed", "pending".
            limit: Max events to return.

        Returns:
            dict with keys: events (list), total (int)
        """
        params: dict[str, str] = {"limit": str(limit)}
        if webhook_id:
            params["webhookId"] = webhook_id
        if status:
            params["status"] = status
        return self._request("GET", "/events", params=params)

    def test_webhook(self, webhook_id: str) -> dict[str, Any]:
        """Send a test ping to a webhook endpoint.

        Args:
            webhook_id: ID of the webhook to test.

        Returns:
            dict with keys: success (bool), statusCode, latencyMs, error
        """
        return self._request("POST", f"/test/{webhook_id}")
