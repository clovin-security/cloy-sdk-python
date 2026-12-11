"""
ApiKeysClient — Platform API Key Management

Manages tenant API keys at ``/api/v1/keys`` including list, create, update,
revoke, rotate, and validate operations.

Usage:
    from cloy import ApiKeysClient
    client = ApiKeysClient(bearer_token="eyJ...")
    keys = client.list_keys()
    created = client.create_key(name="CI", permissions=["pipeline:execute"])

Note:
    Base URL: /api/v1/keys
    Auth:     Authorization: Bearer <JWT>
"""

from __future__ import annotations

import time

import httpx
from typing import Any, Callable, Optional, cast

from .auth import build_auth_headers
from .constants import (
    DEFAULT_BASE_URL,
    DEFAULT_TIMEOUT,
    SDK_HEADERS,
)
from .exceptions import CloyApiError
from .http_utils import (
    build_request_headers,
    parse_response_json,
    request_with_retries,
)


class ApiKeysClient:
    """Sync client for platform API key management.

    Usage:
        client = ApiKeysClient(bearer_token="eyJ...")
        keys = client.list_keys()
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
        """Initialize the ApiKeysClient.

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

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Any] = None,
        params: Optional[dict[str, str]] = None,
    ) -> Any:
        url = f"/api/v1/keys{path}"
        extra_headers, req_id = build_request_headers(method, extra=None)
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

    def list_keys(self, include_revoked: bool = False) -> dict[str, Any]:
        """List API keys for the current user.

        Args:
            include_revoked: Include revoked keys in the response.

        Returns:
            dict with key metadata list.
        """
        params = {"includeRevoked": "true" if include_revoked else "false"}
        return cast(dict[str, Any], self._request("GET", "", params=params))

    def get_key(self, key_id: str) -> dict[str, Any]:
        """Get a single API key by ID.

        Args:
            key_id: API key identifier.

        Returns:
            Key metadata dict.
        """
        return cast(dict[str, Any], self._request("GET", f"/{key_id}"))

    def create_key(self, body: dict[str, Any]) -> dict[str, Any]:
        """Create a new API key.

        Args:
            body: Create request (name, permissions, limits, etc.).

        Returns:
            dict including the full key (shown once).
        """
        return cast(dict[str, Any], self._request("POST", "", body))

    def update_key(self, key_id: str, body: dict[str, Any]) -> dict[str, Any]:
        """Update an API key's name, permissions, or limits.

        Args:
            key_id: API key identifier.
            body: Fields to update.

        Returns:
            Updated key metadata.
        """
        return cast(dict[str, Any], self._request("PATCH", f"/{key_id}", body))

    def revoke_key(self, key_id: str) -> dict[str, Any]:
        """Revoke an API key permanently.

        Args:
            key_id: API key identifier.

        Returns:
            Revocation result dict.
        """
        return cast(dict[str, Any], self._request("DELETE", f"/{key_id}"))

    def rotate_key(self, key_id: str) -> dict[str, Any]:
        """Rotate an API key (revoke old, create replacement).

        Args:
            key_id: API key identifier.

        Returns:
            dict with the new key secret (shown once).
        """
        return cast(dict[str, Any], self._request("POST", f"/{key_id}/rotate"))

    def validate_key(self, api_key: str) -> dict[str, Any]:
        """Validate an API key string.

        Args:
            api_key: Full API key to validate.

        Returns:
            Validation result dict.
        """
        return cast(dict[str, Any], self._request("POST", "/validate", params={"apiKey": api_key}))
