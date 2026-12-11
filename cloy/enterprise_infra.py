"""
EnterpriseInfraClient — Enterprise Infrastructure Integration Connectors

Manages connections to enterprise infrastructure platforms (cloud providers,
identity systems, CI/CD pipelines, container registries, secret managers,
etc.) for automated security scanning and compliance assessments.

Usage:
    from cloy import EnterpriseInfraClient, EnterpriseInfraApiError
    client = EnterpriseInfraClient(bearer_token="eyJ...")
    client.save_connector("siem", "splunk", {"host": "...", "token": "..."})
    result = client.test_connector("siem", "splunk")

Note:
    Base URL: /api/v1/integrations/{category}  (one route set per connector category, see CONNECTOR_CATEGORIES)
    Auth:     Authorization: Bearer <token>
"""

from __future__ import annotations

import httpx
from typing import Any, Optional, cast

from .auth import build_auth_headers
from .constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, SDK_HEADERS
from .http_utils import parse_response_json


CONNECTOR_CATEGORIES: tuple[str, ...] = (
    "app-security",
    "backup-storage",
    "cicd",
    "collaboration",
    "config-mgmt",
    "container-registry",
    "container-security",
    "dlp",
    "email-security",
    "endpoint-security",
    "firewall-waf",
    "iam",
    "mdm",
    "sase",
    "secret-management",
    "servers",
    "servers-databases-compliance",
    "siem",
    "soar",
    "soar-cnapp-vm",
    "threat-intel",
    "ticketing",
    "virtualization",
    "vpn",
    "vulnerability-management",
)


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
        client.save_connector("siem", "splunk", {"host": "...", "token": "..."})
        result = client.test_connector("siem", "splunk", {"host": "...", "token": "..."})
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
        url = f"{self._base}/api/v1/integrations{path}"
        headers = {
            **build_auth_headers(bearer_token=self._token),
            "Content-Type": "application/json",
            **SDK_HEADERS,
        }
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.request(
                method, url, json=body, params=params, headers=headers
            )
            if resp.is_success:
                try:
                    bare = resp.json()
                except ValueError:
                    bare = None
                if isinstance(bare, list):
                    # some category routes answer a bare JSON list (GET /{category}/connectors)
                    return bare
            data = parse_response_json(resp, error_factory=EnterpriseInfraApiError)
            if resp.is_error:
                msg = data.get("detail") or data.get("message") or resp.reason_phrase
                raise EnterpriseInfraApiError(msg, resp.status_code, data)
            return data.get("data", data)

    # =========================================================================
    # CATALOG
    # =========================================================================

    def list_categories(self) -> dict[str, Any]:
        """Connector categories; each has its own routes under ``/api/v1/integrations/{category}``."""
        return {"categories": list(CONNECTOR_CATEGORIES)}

    def list_connectors(self, category: str) -> dict[str, Any]:
        """Connectors of one category."""
        out = self._request("GET", f"/{category}/connectors")
        return {"connectors": out} if isinstance(out, list) else cast(dict[str, Any], out)

    def get_connector(self, category: str, connector_id: str) -> dict[str, Any]:
        """One connector with its connection state."""
        return cast(dict[str, Any], self._request("GET", f"/{category}/connectors/{connector_id}"))

    # =========================================================================
    # CONNECTOR MANAGEMENT
    # =========================================================================

    def save_connector(self, category: str, connector_id: str, credentials: dict[str, Any]) -> dict[str, Any]:
        """Store credentials for a connector."""
        return cast(dict[str, Any], self._request("POST", f"/{category}/connectors/{connector_id}", {"credentials": credentials}))

    def remove_connector(self, category: str, connector_id: str) -> None:
        """Disconnect a connector."""
        self._request("DELETE", f"/{category}/connectors/{connector_id}")

    def test_connector(self, category: str, connector_id: str, credentials: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        """Test a connector. Most categories test the ``credentials`` you pass (the route requires a body); ``collaboration`` tests the stored ones."""
        return cast(
            dict[str, Any],
            self._request("POST", f"/{category}/connectors/{connector_id}/test", {"credentials": credentials or {}}),
        )

    def trigger_scan(self, category: str, connector_id: str, options: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        """Start a connector scan. Only categories with a scan route accept it (today: ``collaboration``)."""
        return cast(dict[str, Any], self._request("POST", f"/{category}/connectors/{connector_id}/scan", options or {}))

    def get_scan_history(self, category: str, connector_id: str, limit: int = 20) -> dict[str, Any]:
        """Audit history of a connector's scans (today: ``collaboration``)."""
        return cast(dict[str, Any], self._request("GET", f"/{category}/connectors/{connector_id}/audit-history", params={"limit": str(limit)}))

    def get_health(self, category: str) -> dict[str, Any]:
        """Health of the configured connectors in one category."""
        return cast(dict[str, Any], self._request("GET", f"/{category}/health"))
