"""
CollaborationClient — Enterprise Collaboration Tool Integrations

Manages connectors to collaboration platforms (Slack, Teams, Jira,
PagerDuty, ServiceNow, etc.) for automated finding delivery and
security workflow integration.

Usage:
    from cloy import CollaborationClient, CollaborationApiError
    client = CollaborationClient(bearer_token="eyJ...")
    client.save_connector("jira", {"url": "...", "token": "..."})
    client.test_connector("jira")

Note:
    Base URL: /api/v1/integrations/collaboration
    Auth:     X-Cloy-Api-Key: cloy_sk_*  or  Authorization: Bearer <jwt>
"""

from __future__ import annotations

import httpx
from typing import Any, Optional, cast

from .auth import build_auth_headers
from .constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, SDK_HEADERS
from .http_utils import parse_response_json


class CollaborationApiError(Exception):
    """Raised when the collaboration connectors API returns an error response.

    Args:
        message: Human-readable error description.
        status_code: HTTP status code (0 if network/unknown error).
        body: Optional parsed response body for context.

    Example:
        >>> raise CollaborationApiError("Connector not found", 404)
    """

    def __init__(self, message: str, status_code: int = 0, body: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body

    def __repr__(self) -> str:
        return f"CollaborationApiError({self.status_code}: {self})"


class CollaborationClient:
    """Sync client for the collaboration connectors API.

    Manages connections to third-party collaboration tools for
    automated security finding delivery and workflow integration.

    Usage:
        client = CollaborationClient(bearer_token="ey...")
        client.save_connector("jira", {"url": "...", "token": "..."})
        client.test_connector("jira")
    """

    def __init__(
        self,
        bearer_token: str | None = None,
        api_key: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        """Initialize the CollaborationClient.

        Args:
            bearer_token: JWT bearer token for authentication.
            api_key: Cloy pipeline API key (``cloy_sk_*``) as an alternative.
            base_url: Base URL for the Cloy API. Defaults to
                ``https://api.clovinsec.com``.
            timeout: HTTP request timeout in seconds (default 30.0).

        Raises:
            ValueError: If neither bearer_token nor api_key is provided.
        """
        if not bearer_token and not api_key:
            raise ValueError("bearer_token or api_key is required")
        self._api_key = api_key
        self._bearer_token = bearer_token
        self._base = base_url.rstrip("/")
        self._timeout = timeout

    def set_token(self, token: str) -> None:
        """Update the bearer token used for API authentication.

        Args:
            token: New bearer token to use for subsequent requests.
        """
        self._bearer_token = token
        self._api_key = None

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Any] = None,
        params: Optional[dict[str, str]] = None,
    ) -> Any:
        url = f"{self._base}/api/v1/integrations/collaboration{path}"
        headers = {
            **build_auth_headers(api_key=self._api_key, bearer_token=self._bearer_token),
            "Content-Type": "application/json",
            **SDK_HEADERS,
        }
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.request(
                method, url, json=body, params=params, headers=headers
            )
            data = parse_response_json(resp, error_factory=CollaborationApiError)
            if resp.is_error:
                msg = data.get("detail") or data.get("message") or resp.reason_phrase
                raise CollaborationApiError(msg, resp.status_code, data)
            return data.get("data", data)

    # =========================================================================
    # CONNECTORS
    # =========================================================================

    def list_connectors(self) -> dict[str, Any]:
        """List all available collaboration connectors.

        Returns:
            dict with keys: connectors (list), total (int)
        """
        return cast(dict[str, Any], self._request("GET", "/connectors"))

    def get_connector(self, connector_id: str) -> dict[str, Any]:
        """Get details for a specific connector.

        Args:
            connector_id: ID of the connector to retrieve.

        Returns:
            dict with connector details and configuration schema.
        """
        return cast(dict[str, Any], self._request("GET", f"/connectors/{connector_id}"))

    def save_connector(
        self,
        connector_id: str,
        credentials: dict[str, Any],
    ) -> dict[str, Any]:
        """Save or update credentials/configuration for a connector.

        Credentials are stored encrypted per tenant.

        Args:
            connector_id: ID of the connector to configure.
            credentials: Connector-specific credentials and settings.

        Returns:
            dict with connector status.
        """
        return cast(dict[str, Any], self._request("POST", f"/connectors/{connector_id}", {"credentials": credentials}))

    def remove_connector(self, connector_id: str) -> None:
        """Remove stored credentials for a connector.

        Args:
            connector_id: ID of the connector to remove.
        """
        self._request("DELETE", f"/connectors/{connector_id}")

    def test_connector(self, connector_id: str) -> dict[str, Any]:
        """Test connectivity for a configured connector.

        Args:
            connector_id: ID of the connector to test.

        Returns:
            dict with keys: success (bool), latencyMs, details, error
        """
        return cast(dict[str, Any], self._request("POST", f"/connectors/{connector_id}/test"))

    def trigger_scan(
        self,
        connector_id: str,
        options: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Trigger a security audit scan via the connector.

        Args:
            connector_id: ID of the connector to scan through.
            options: Optional scan configuration options.

        Returns:
            dict with keys: scanId, connectorId, status, startedAt
        """
        return cast(dict[str, Any], self._request("POST", f"/connectors/{connector_id}/scan", options or {}))

    def get_scan_history(
        self,
        connector_id: str,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Get recent scan results for a connector.

        Args:
            connector_id: ID of the connector.
            limit: Maximum number of scan records to return.

        Returns:
            dict with keys: scans (list), total (int)
        """
        return cast(dict[str, Any], self._request(
            "GET",
            f"/connectors/{connector_id}/audit-history",
            params={"limit": str(limit)},
        ))

    def get_health(self) -> dict[str, Any]:
        """Get aggregate health status for all configured connectors.

        Returns:
            dict with keys: healthy, degraded, offline, connectors (list)
        """
        return cast(dict[str, Any], self._request("GET", "/health"))
