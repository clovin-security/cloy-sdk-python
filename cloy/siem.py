"""
SiemClient — SIEM Platform Operations

Provides unified access to connected SIEM platforms (Elasticsearch/
Kibana, Wazuh) for querying security events, managing alert rules,
and triggering active responses.

Usage:
    from cloy import SiemClient, SiemApiError
    client = SiemClient(bearer_token="eyJ...")
    status = client.get_status()
    hits = client.elasticsearch_search(index="cloy-findings", query={"match_all": {}})

Note:
    Base URL: /api/v1/integrations/siem
    Auth:     Authorization: Bearer <token>
"""

from __future__ import annotations

from typing import Any, Optional, cast

import httpx

from .auth import build_auth_headers
from .constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, SDK_HEADERS
from .http_utils import parse_response_json


class SiemApiError(Exception):
    """Raised when the SIEM operations API returns an error response.

    Args:
        message: Human-readable error description.
        status_code: HTTP status code (0 if network/unknown error).
        body: Optional parsed response body for context.

    Example:
        >>> raise SiemApiError("Search failed", 500, {"error": "..."})
    """

    def __init__(self, message: str, status_code: int = 0, body: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body

    def __repr__(self) -> str:
        return f"SiemApiError({self.status_code}: {self})"


class SiemClient:
    """Sync client for the SIEM operations API.

    Provides unified access to Elasticsearch and Wazuh platforms for
    security event querying, alert rule management, and active response.

    Usage:
        client = SiemClient(bearer_token="ey...")
        status = client.get_status()
        hits = client.elasticsearch_search(index="cloy-findings", query={"match_all": {}})
    """

    def __init__(
        self,
        bearer_token: str | None = None,
        api_key: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        """Initialize the SiemClient.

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
        url = f"{self._base}/api/v1/integrations/siem{path}"
        headers = {
            **build_auth_headers(api_key=self._api_key, bearer_token=self._bearer_token),
            "Content-Type": "application/json",
            **SDK_HEADERS,
        }
        with httpx.Client(timeout=self._timeout) as client:
            try:
                resp = client.request(
                    method, url, json=body, params=params, headers=headers
                )
            except httpx.TimeoutException as e:
                raise SiemApiError(f"Request timed out: {e}", 0) from e
            except httpx.RequestError as e:
                raise SiemApiError(f"Network error: {e}", 0) from e
            data = parse_response_json(resp, error_factory=SiemApiError)
            if resp.is_error:
                msg = data.get("detail") or data.get("message") or resp.reason_phrase
                raise SiemApiError(msg, resp.status_code, data)
            return data.get("data", data)

    # =========================================================================
    # STATUS + ACTIVITY
    # =========================================================================

    def get_status(self) -> dict[str, Any]:
        """Get connection status and capabilities for all configured SIEM platforms.

        Returns:
            dict with key: platforms (list of status dicts)
        """
        return cast(dict[str, Any], self._request("GET", "/status"))

    def get_activity(
        self,
        limit: int = 50,
        since: Optional[str] = None,
        platform: Optional[str] = None,
    ) -> dict[str, Any]:
        """Get recent SIEM activity log entries.

        Args:
            limit: Maximum number of events to return.
            since: ISO 8601 timestamp to filter events after.
            platform: Filter to a specific SIEM platform.

        Returns:
            dict with keys: events (list), total (int)
        """
        params: dict[str, str] = {"limit": str(limit)}
        if since:
            params["since"] = since
        if platform:
            params["platform"] = platform
        return cast(dict[str, Any], self._request("GET", "/activity", params=params))

    # =========================================================================
    # ELASTICSEARCH
    # =========================================================================

    def elasticsearch_search(
        self,
        index: str,
        query: dict[str, Any],
        size: int = 10,
        from_: int = 0,
        sort: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        """Execute a search query against Elasticsearch.

        Args:
            index: Elasticsearch index to search.
            query: Elasticsearch query DSL.
            size: Maximum number of results to return.
            from_: Offset for pagination.
            sort: Optional sort criteria.

        Returns:
            dict with keys: hits (list), total (int), took (int)
        """
        body: dict[str, Any] = {"index": index, "query": query, "size": size, "from": from_}
        if sort:
            body["sort"] = sort
        return cast(dict[str, Any], self._request("POST", "/elasticsearch/search", body))

    def list_indices(self) -> dict[str, Any]:
        """List all Elasticsearch indices.

        Returns:
            dict with key: indices (list[{name, health, docsCount, size}])
        """
        return cast(dict[str, Any], self._request("GET", "/elasticsearch/indices"))

    def create_index(
        self,
        index_name: str,
        mapping: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Create a new Elasticsearch index with optional field mapping.

        Args:
            index_name: Name of the index to create.
            mapping: Optional Elasticsearch field mapping definition.

        Returns:
            dict with creation result.
        """
        return cast(dict[str, Any], self._request(
            "POST",
            "/elasticsearch/create-index",
            {"indexName": index_name, "mapping": mapping},
        ))

    def delete_index(self, index_name: str) -> dict[str, Any]:
        """Delete an Elasticsearch index.

        Args:
            index_name: Name of the index to delete.
        """
        return cast(dict[str, Any], self._request("DELETE", f"/elasticsearch/index/{index_name}"))

    def get_cluster_stats(self) -> dict[str, Any]:
        """Get Elasticsearch cluster health and statistics.

        Returns:
            dict with cluster statistics.
        """
        return cast(dict[str, Any], self._request("GET", "/elasticsearch/cluster-stats"))

    # =========================================================================
    # ELASTICSEARCH ALERT RULES
    # =========================================================================

    def list_rules(self, active: Optional[bool] = None) -> dict[str, Any]:
        """List all Elasticsearch alert rules.

        Args:
            active: Filter to active or inactive rules only.

        Returns:
            dict with keys: rules (list), total (int)
        """
        params: dict[str, str] = {}
        if active is not None:
            params["active"] = str(active).lower()
        return cast(dict[str, Any], self._request("GET", "/elasticsearch/rules", params=params))

    def get_rule(self, rule_id: str) -> dict[str, Any]:
        """Get a specific Elasticsearch alert rule.

        Args:
            rule_id: ID of the rule to retrieve.

        Returns:
            dict with rule details.
        """
        return cast(dict[str, Any], self._request("GET", f"/elasticsearch/rules/{rule_id}"))

    def create_rule(
        self,
        name: str,
        query: str,
        index: str,
        severity: str,
        description: Optional[str] = None,
        schedule: Optional[str] = None,
    ) -> dict[str, Any]:
        """Create a new Elasticsearch alert rule.

        Args:
            name: Human-readable rule name.
            query: Elasticsearch query string for alert conditions.
            index: Index to monitor.
            severity: Alert severity level.
            description: Optional rule description.
            schedule: Optional cron schedule for rule evaluation.

        Returns:
            dict with created rule details.
        """
        body: dict[str, Any] = {
            "name": name,
            "query": query,
            "index": index,
            "severity": severity,
        }
        if description:
            body["description"] = description
        if schedule:
            body["schedule"] = schedule
        return cast(dict[str, Any], self._request("POST", "/elasticsearch/rules", body))

    def update_rule(self, rule_id: str, **updates: Any) -> dict[str, Any]:
        """Update an existing Elasticsearch alert rule.

        Args:
            rule_id: ID of the rule to update.
            **updates: Field names and new values.

        Returns:
            dict with updated rule details.
        """
        body = {k: v for k, v in updates.items() if v is not None}
        return cast(dict[str, Any], self._request("PUT", f"/elasticsearch/rules/{rule_id}", body))

    def delete_rule(self, rule_id: str) -> None:
        """Delete an Elasticsearch alert rule.

        Args:
            rule_id: ID of the rule to delete.
        """
        self._request("DELETE", f"/elasticsearch/rules/{rule_id}")

    def activate_rule(self, rule_id: str) -> dict[str, Any]:
        """Activate an alert rule.

        Args:
            rule_id: ID of the rule to activate.

        Returns:
            dict with activation result.
        """
        return cast(dict[str, Any], self._request("POST", f"/elasticsearch/rules/{rule_id}/activate"))

    def deactivate_rule(self, rule_id: str) -> dict[str, Any]:
        """Deactivate an alert rule without deleting it.

        Args:
            rule_id: ID of the rule to deactivate.

        Returns:
            dict with deactivation result.
        """
        return cast(dict[str, Any], self._request("POST", f"/elasticsearch/rules/{rule_id}/deactivate"))

    # =========================================================================
    # WAZUH
    # =========================================================================

    def get_wazuh_alerts(
        self,
        level: Optional[int] = None,
        agent_id: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Get recent Wazuh alerts.

        Args:
            level: Minimum alert level to filter.
            agent_id: Filter alerts from a specific agent.
            limit: Maximum number of alerts to return.
            offset: Offset for pagination.

        Returns:
            dict with keys: alerts (list), total (int)
        """
        params: dict[str, str] = {"limit": str(limit), "offset": str(offset)}
        if level is not None:
            params["level"] = str(level)
        if agent_id:
            params["agentId"] = agent_id
        return cast(dict[str, Any], self._request("GET", "/wazuh/alerts", params=params))

    def list_wazuh_agents(
        self,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List Wazuh agents.

        Args:
            status: Filter by agent status (active, disconnected, pending).
            limit: Maximum number of agents to return.

        Returns:
            dict with keys: agents (list), total (int)
        """
        params: dict[str, str] = {"limit": str(limit)}
        if status:
            params["status"] = status
        return cast(dict[str, Any], self._request("GET", "/wazuh/agents", params=params))

    def list_wazuh_rules(
        self,
        search: Optional[str] = None,
        level: Optional[int] = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        """List Wazuh detection rules.

        Args:
            search: Free-text search against rule descriptions.
            level: Filter by minimum rule level.
            limit: Maximum number of rules to return.

        Returns:
            dict with keys: rules (list), total (int)
        """
        params: dict[str, str] = {"limit": str(limit)}
        if search:
            params["search"] = search
        if level is not None:
            params["level"] = str(level)
        return cast(dict[str, Any], self._request("GET", "/wazuh/rules", params=params))

    def trigger_wazuh_active_response(
        self,
        agent_id: str,
        command: str,
        arguments: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Trigger a Wazuh active response action on an agent.

        Active responses execute pre-configured scripts on the agent
        (e.g., block an IP, kill a process, run a script).

        Args:
            agent_id: ID of the target Wazuh agent.
            command: Active response command to execute.
            arguments: Optional command arguments.

        Returns:
            dict with keys: success (bool), message
        """
        body: dict[str, Any] = {"agentId": agent_id, "command": command}
        if arguments:
            body["arguments"] = arguments
        return cast(dict[str, Any], self._request("POST", "/wazuh/active-response", body))
