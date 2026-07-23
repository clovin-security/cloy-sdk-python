"""
EnterpriseInfraClient — Enterprise Infrastructure Integration Connectors

Manages connections to enterprise infrastructure platforms (cloud providers,
identity systems, CI/CD pipelines, container registries, secret managers,
etc.) for automated security scanning and compliance assessments.

Usage:
    from cloy import EnterpriseInfraClient, EnterpriseInfraApiError
    client = EnterpriseInfraClient(bearer_token="eyJ...")
    client.save_connector("aws", {"accessKeyId": "...", "secretAccessKey": "..."})
    result = client.trigger_scan("aws")

Note:
    Base URL: /api/v1/integrations/enterprise-infra
    Auth:     Authorization: Bearer <token>
"""

from __future__ import annotations

import httpx
from typing import Any, Optional

from .auth import build_auth_headers
from .constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, USER_AGENT
from .http_utils import parse_response_json


class EnterpriseInfraApiError(Exception):
    """Raised when the enterprise infrastructure API returns an error response.

    Args:
        message: Human-readable error description.
        status_code: HTTP status code (0 if network/unknown error).
        body: Optional parsed response body for context.

    Example:
        >>> raise EnterpriseInfraApiError("Connector not found", 404)
    """

    def __init__(self, message: str, status_code: int = 0, body: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body

    def __repr__(self) -> str:
        return f"EnterpriseInfraApiError({self.status_code}: {self})"


class EnterpriseInfraClient:
    """Sync client for the enterprise infrastructure connectors API.

    Manages connections to cloud providers, identity systems, CI/CD
    pipelines, and other infrastructure for automated scanning.

    Usage:
        client = EnterpriseInfraClient(bearer_token="ey...")
        client.save_connector("aws", {"accessKeyId": "...", "secretAccessKey": "..."})
        result = client.trigger_scan("aws")
    """

    def __init__(
        self,
        bearer_token: str,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        """Initialize the EnterpriseInfraClient.

        Args:
            bearer_token: JWT bearer token for authentication.
            base_url: Base URL for the Cloy API. Defaults to
                ``https://api.clovinsec.com``.
            timeout: HTTP request timeout in seconds (default 30.0).

        Raises:
            ValueError: If bearer_token is not provided.
        """
        if not bearer_token:
            raise ValueError("bearer_token is required")
        self._token = bearer_token
        self._base = base_url.rstrip("/")
        self._timeout = timeout

    def set_token(self, token: str) -> None:
        """Update the bearer token used for API authentication.

        Args:
            token: New bearer token to use for subsequent requests.
        """
        self._token = token

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Any] = None,
        params: Optional[dict[str, str]] = None,
    ) -> Any:
        url = f"{self._base}/api/v1/integrations/enterprise-infra{path}"
        headers = {
            **build_auth_headers(bearer_token=self._token),
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        }
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.request(
                method, url, json=body, params=params, headers=headers
            )
            data = parse_response_json(resp, error_factory=EnterpriseInfraApiError)
            if resp.is_error:
                msg = data.get("detail") or data.get("message") or resp.reason_phrase
                raise EnterpriseInfraApiError(msg, resp.status_code, data)
            return data.get("data", data)

    # =========================================================================
    # CATALOG
    # =========================================================================

    def list_categories(self) -> dict[str, Any]:
        """List all infrastructure integration categories.

        Returns:
            dict with key: categories (list[str])
        """
        return self._request("GET", "/categories")

    def list_connectors(self, category: Optional[str] = None) -> dict[str, Any]:
        """List all available infrastructure connectors.

        Args:
            category: Filter connectors by category.

        Returns:
            dict with keys: connectors (list), total (int)
        """
        params: dict[str, str] = {}
        if category:
            params["category"] = category
        return self._request("GET", "/connectors", params=params)

    def get_connector(self, connector_id: str) -> dict[str, Any]:
        """Get details and configuration schema for a specific connector.

        Args:
            connector_id: ID of the connector to retrieve.

        Returns:
            dict with connector details and configuration schema.
        """
        return self._request("GET", f"/connectors/{connector_id}")

    # =========================================================================
    # CONFIGURATION
    # =========================================================================

    def save_connector(
        self,
        connector_id: str,
        credentials: dict[str, Any],
    ) -> dict[str, Any]:
        """Save or update credentials for an infrastructure connector.

        Credentials are encrypted per tenant.

        Args:
            connector_id: ID of the connector to configure.
            credentials: Connector-specific credentials and settings.

        Returns:
            dict with connector status.
        """
        return self._request("POST", f"/connectors/{connector_id}", {"credentials": credentials})

    def remove_connector(self, connector_id: str) -> None:
        """Remove stored credentials for a connector.

        Args:
            connector_id: ID of the connector to remove.
        """
        self._request("DELETE", f"/connectors/{connector_id}")

    # =========================================================================
    # TESTING + SCANNING
    # =========================================================================

    def test_connector(self, connector_id: str) -> dict[str, Any]:
        """Test connectivity and authentication for a configured connector.

        Args:
            connector_id: ID of the connector to test.

        Returns:
            dict with keys: success (bool), latencyMs, permissions, error
        """
        return self._request("POST", f"/connectors/{connector_id}/test")

    def trigger_scan(
        self,
        connector_id: str,
        options: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Trigger a security scan for the connected infrastructure.

        Returns immediately with a scan ID. Poll get_scan_history() for results.

        Args:
            connector_id: ID of the connector to scan through.
            options: Optional scan configuration options.

        Returns:
            dict with keys: scanId, connectorId, status, startedAt
        """
        return self._request("POST", f"/connectors/{connector_id}/scan", options or {})

    def get_scan_history(
        self,
        connector_id: str,
        limit: int = 20,
    ) -> dict[str, Any]:
        """Get scan history for a connector.

        Args:
            connector_id: ID of the connector.
            limit: Maximum number of scan records to return.

        Returns:
            dict with keys: scans (list), total (int)
        """
        return self._request(
            "GET",
            f"/connectors/{connector_id}/history",
            params={"limit": str(limit)},
        )

    def get_health(self) -> dict[str, Any]:
        """Get aggregate health status for all configured connectors.

        Returns:
            dict with keys: healthy (int), degraded (int), offline (int),
            connectors (list)
        """
        return self._request("GET", "/health")
