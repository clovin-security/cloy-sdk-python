"""
AgentsClient — Ad-hoc Agent Runs and Agent Listing

Starts durable agent runs against tenant-registered agents (or persona-named
agents) and polls their status. Distinct from ``CloyClient`` pipeline scans —
this surface wraps ``/api/v1/agents/{name}/runs`` for agent-authoring flows.

Usage:
    from cloy import AgentsClient
    client = AgentsClient(api_key="cloy_live_...")
    run_id = client.run("pentester", "Review the WAF bypass notes for example.com")
    status = client.run_status(run_id)

    async with AsyncAgentsClient(api_key="cloy_live_...") as client:
        run_id = await client.run("pentester", "Enumerate subdomains")

Note:
    Base URL: /api/v1/agents
    Auth:     X-Cloy-Api-Key (cloy_live_* / cloy_test_*) or Bearer JWT.
              Runs require ``agents:execute``; reads require
              ``agents:read`` / ``agents:view`` key permissions.
"""

from __future__ import annotations

import time

import httpx
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Union

from .auth import build_auth_headers
from .constants import (
    DEFAULT_BASE_URL,
    DEFAULT_TIMEOUT,
    USER_AGENT,
)
from .exceptions import CloyApiError
from .http_utils import (
    async_request_with_retries,
    build_request_headers,
    parse_response_json,
    request_with_retries,
)


@dataclass
class AgentRunHandle:
    """Handle returned when an agent run is enqueued.

    Attributes:
        runId: Durable run identifier (poll with ``run_status``).
        agentId: Backend agent id the run was enqueued on.
        agentName: Agent name used for the run.
        status: Initial status (``queued``).
        taskId: Underlying task id (same as runId on this surface).
    """

    runId: str
    agentId: str = ""
    agentName: str = ""
    status: str = "queued"
    taskId: str = ""

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AgentRunHandle":
        run_id = str(d.get("runId") or d.get("id") or d.get("taskId") or "")
        return cls(
            runId=run_id,
            agentId=str(d.get("agentId") or ""),
            agentName=str(d.get("agentName") or ""),
            status=str(d.get("status") or "queued"),
            taskId=str(d.get("taskId") or run_id),
        )


@dataclass
class AgentRunStatus:
    """Tenant-scoped agent run status snapshot.

    Attributes:
        runId: Durable run identifier.
        status: Normalized status (``running`` / ``completed`` / ``failed`` /
            backend-specific values pass through).
        rawStatus: Backend-native status string.
        agentId: Agent id that owns the run.
        persona: Persona type recorded on the run.
        taskId: Underlying task id.
        sessionId: Local-agent session id when bound.
        error: Error detail when the run failed.
        iterations: Agent iteration count.
        findingsCount: Findings recorded so far.
        createdAt: Run creation timestamp.
        metadata: Run metadata dict.
    """

    runId: str
    status: str
    rawStatus: str = ""
    agentId: str = ""
    persona: str = ""
    taskId: str = ""
    sessionId: str = ""
    error: Optional[str] = None
    iterations: Optional[int] = None
    findingsCount: Optional[int] = None
    createdAt: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AgentRunStatus":
        return cls(
            runId=str(d.get("runId") or d.get("id") or ""),
            status=str(d.get("status") or "unknown"),
            rawStatus=str(d.get("rawStatus") or ""),
            agentId=str(d.get("agentId") or ""),
            persona=str(d.get("persona") or ""),
            taskId=str(d.get("taskId") or ""),
            sessionId=str(d.get("sessionId") or ""),
            error=d.get("error"),
            iterations=d.get("iterations"),
            findingsCount=d.get("findingsCount"),
            createdAt=str(d.get("createdAt") or ""),
            metadata=d.get("metadata") if isinstance(d.get("metadata"), dict) else {},
        )


def _extract_run_payload(resp: dict[str, Any]) -> dict[str, Any]:
    data = resp.get("data", resp)
    return data if isinstance(data, dict) else {}


def _run_body(
    task: str,
    *,
    objective: Optional[str],
    target: Optional[str],
    parameters: Optional[dict[str, Any]],
    metadata: Optional[dict[str, Any]],
) -> dict[str, Any]:
    body: dict[str, Any] = {"task": task}
    if objective:
        body["objective"] = objective
    if target:
        body["target"] = target
    if parameters:
        body["parameters"] = dict(parameters)
    if metadata:
        body["metadata"] = dict(metadata)
    return body


def _normalize_run_input(
    input: Union[str, dict[str, Any]],
) -> dict[str, Any]:
    """Normalize the ``run`` input argument into request fields.

    Args:
        input: Task string, or a dict with ``task``/``objective``/``target``/
            ``parameters``/``metadata`` keys.

    Returns:
        Dict with normalized task/objective/target/parameters/metadata.
    """
    if isinstance(input, str):
        return {"task": input}
    if not isinstance(input, dict):
        raise ValueError("run input must be a task string or dict")
    task = str(input.get("task") or input.get("objective") or "").strip()
    if not task:
        raise ValueError("run input requires a non-empty task")
    return {
        "task": task,
        "objective": input.get("objective"),
        "target": input.get("target"),
        "parameters": input.get("parameters"),
        "metadata": input.get("metadata"),
    }


class AgentsClient:
    """Sync client for ad-hoc agent runs and agent listing.

    Usage:
        client = AgentsClient(api_key="cloy_live_...")
        run_id = client.run("pentester", "Enumerate subdomains")
    """

    def __init__(
        self,
        api_key: str | None = None,
        bearer_token: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        on_request: Optional[Callable[[str, str, dict[str, str]], None]] = None,
        on_response: Optional[Callable[[str, str, int, float, str], None]] = None,
    ) -> None:
        """Initialize the AgentsClient.

        Args:
            api_key: Platform API key (``cloy_live_*`` / ``cloy_test_*``).
            bearer_token: JWT bearer token. Alternative to api_key.
            base_url: Cloy API base URL.
            timeout: HTTP timeout in seconds.
            on_request: Optional pre-request callback.
            on_response: Optional post-response callback.

        Raises:
            ValueError: If neither api_key nor bearer_token is provided.
        """
        if not api_key and not bearer_token:
            raise ValueError("api_key or bearer_token is required")
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._on_request = on_request
        self._on_response = on_response
        self._last_request_id = ""
        auth_headers = build_auth_headers(api_key=api_key, bearer_token=bearer_token)
        self._http = httpx.Client(
            base_url=self._base,
            headers={**auth_headers, "User-Agent": USER_AGENT},
            timeout=self._timeout,
        )

    @property
    def last_request_id(self) -> str:
        """Request ID of the most recent API call."""
        return self._last_request_id

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._http.close()

    def __enter__(self) -> "AgentsClient":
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
        url = f"/api/v1/agents{path}"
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
            self._on_response(
                method,
                path,
                resp.status_code,
                time.monotonic() - start,
                self._last_request_id,
            )

        if resp.is_error:
            msg = data.get("detail") or data.get("message") or resp.reason_phrase
            raise CloyApiError.from_response(str(msg), resp.status_code, data)

        return data

    def run(
        self,
        agent_name: str,
        input: Union[str, dict[str, Any]],
        *,
        target: Optional[str] = None,
        parameters: Optional[dict[str, Any]] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> str:
        """Start a durable agent run and return its runId.

        Args:
            agent_name: Agent name, id, or persona type resolvable in the tenant.
            input: Task string, or a dict with task/objective/target/
                parameters/metadata keys.
            target: Optional run target (URL/host/app) when not in input dict.
            parameters: Optional run parameters dict.
            metadata: Optional run metadata dict.

        Returns:
            runId string for polling via ``run_status``.
        """
        fields = _normalize_run_input(input)
        body = _run_body(
            fields["task"],
            objective=fields.get("objective"),
            target=target or fields.get("target"),
            parameters=parameters or fields.get("parameters"),
            metadata=metadata or fields.get("metadata"),
        )
        resp = self._request("POST", f"/{agent_name}/runs", body)
        handle = AgentRunHandle.from_dict(_extract_run_payload(resp))
        if not handle.runId:
            raise CloyApiError("Failed to get runId from run response", 0, resp)
        return handle.runId

    def start_run(
        self,
        agent_name: str,
        input: Union[str, dict[str, Any]],
        **kwargs: Any,
    ) -> AgentRunHandle:
        """Start a durable agent run and return the full handle.

        Args:
            agent_name: Agent name, id, or persona type resolvable in the tenant.
            input: Task string or dict (see ``run``).
            **kwargs: Optional target/parameters/metadata overrides.

        Returns:
            AgentRunHandle with runId/agentId/status.
        """
        fields = _normalize_run_input(input)
        body = _run_body(
            fields["task"],
            objective=fields.get("objective"),
            target=kwargs.get("target") or fields.get("target"),
            parameters=kwargs.get("parameters") or fields.get("parameters"),
            metadata=kwargs.get("metadata") or fields.get("metadata"),
        )
        resp = self._request("POST", f"/{agent_name}/runs", body)
        handle = AgentRunHandle.from_dict(_extract_run_payload(resp))
        if not handle.runId:
            raise CloyApiError("Failed to get runId from run response", 0, resp)
        return handle

    def run_status(self, run_id: str) -> AgentRunStatus:
        """Get the current status of an agent run.

        Args:
            run_id: Run identifier returned by ``run``/``start_run``.

        Returns:
            AgentRunStatus with normalized status and metadata.
        """
        resp = self._request("GET", f"/runs/{run_id}")
        return AgentRunStatus.from_dict(_extract_run_payload(resp))

    def get_run(self, run_id: str) -> AgentRunStatus:
        """Alias for ``run_status`` (§20 naming)."""
        return self.run_status(run_id)

    def list(self) -> list[dict[str, Any]]:
        """List agents registered in the tenant.

        Returns:
            List of agent dicts from ``GET /api/v1/agents``.
        """
        resp = self._request("GET", "")
        data = resp.get("data", resp)
        rows = data.get("agents") if isinstance(data, dict) else None
        if isinstance(rows, list):
            return rows
        if isinstance(data, list):
            return data
        return []


class AsyncAgentsClient:
    """Async client for ad-hoc agent runs and agent listing.

    Usage:
        async with AsyncAgentsClient(api_key="cloy_live_...") as client:
            run_id = await client.run("pentester", "Enumerate subdomains")
    """

    def __init__(
        self,
        api_key: str | None = None,
        bearer_token: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        on_request: Optional[Callable[[str, str, dict[str, str]], None]] = None,
        on_response: Optional[Callable[[str, str, int, float, str], None]] = None,
    ) -> None:
        """Initialize the AsyncAgentsClient. See AgentsClient for args."""
        if not api_key and not bearer_token:
            raise ValueError("api_key or bearer_token is required")
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._on_request = on_request
        self._on_response = on_response
        self._last_request_id = ""
        auth_headers = build_auth_headers(api_key=api_key, bearer_token=bearer_token)
        self._http = httpx.AsyncClient(
            base_url=self._base,
            headers={**auth_headers, "User-Agent": USER_AGENT},
            timeout=self._timeout,
        )

    @property
    def last_request_id(self) -> str:
        """Request ID of the most recent API call."""
        return self._last_request_id

    async def aclose(self) -> None:
        """Close the underlying async HTTP client."""
        await self._http.aclose()

    async def __aenter__(self) -> "AsyncAgentsClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        body: Optional[Any] = None,
        params: Optional[dict[str, str]] = None,
    ) -> Any:
        url = f"/api/v1/agents{path}"
        extra_headers, req_id = build_request_headers(method)
        self._last_request_id = req_id

        if self._on_request:
            self._on_request(method, path, extra_headers)
        start = time.monotonic()

        resp = await async_request_with_retries(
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
            self._on_response(
                method,
                path,
                resp.status_code,
                time.monotonic() - start,
                self._last_request_id,
            )

        if resp.is_error:
            msg = data.get("detail") or data.get("message") or resp.reason_phrase
            raise CloyApiError.from_response(str(msg), resp.status_code, data)

        return data

    async def run(
        self,
        agent_name: str,
        input: Union[str, dict[str, Any]],
        *,
        target: Optional[str] = None,
        parameters: Optional[dict[str, Any]] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> str:
        """Start a durable agent run and return its runId (async).

        Args:
            agent_name: Agent name, id, or persona type resolvable in the tenant.
            input: Task string, or a dict with task/objective/target/
                parameters/metadata keys.
            target: Optional run target (URL/host/app) when not in input dict.
            parameters: Optional run parameters dict.
            metadata: Optional run metadata dict.

        Returns:
            runId string for polling via ``run_status``.
        """
        fields = _normalize_run_input(input)
        body = _run_body(
            fields["task"],
            objective=fields.get("objective"),
            target=target or fields.get("target"),
            parameters=parameters or fields.get("parameters"),
            metadata=metadata or fields.get("metadata"),
        )
        resp = await self._request("POST", f"/{agent_name}/runs", body)
        handle = AgentRunHandle.from_dict(_extract_run_payload(resp))
        if not handle.runId:
            raise CloyApiError("Failed to get runId from run response", 0, resp)
        return handle.runId

    async def start_run(
        self,
        agent_name: str,
        input: Union[str, dict[str, Any]],
        **kwargs: Any,
    ) -> AgentRunHandle:
        """Start a durable agent run and return the full handle (async).

        Args:
            agent_name: Agent name, id, or persona type resolvable in the tenant.
            input: Task string or dict (see ``run``).
            **kwargs: Optional target/parameters/metadata overrides.

        Returns:
            AgentRunHandle with runId/agentId/status.
        """
        fields = _normalize_run_input(input)
        body = _run_body(
            fields["task"],
            objective=fields.get("objective"),
            target=kwargs.get("target") or fields.get("target"),
            parameters=kwargs.get("parameters") or fields.get("parameters"),
            metadata=kwargs.get("metadata") or fields.get("metadata"),
        )
        resp = await self._request("POST", f"/{agent_name}/runs", body)
        handle = AgentRunHandle.from_dict(_extract_run_payload(resp))
        if not handle.runId:
            raise CloyApiError("Failed to get runId from run response", 0, resp)
        return handle

    async def run_status(self, run_id: str) -> AgentRunStatus:
        """Get the current status of an agent run (async).

        Args:
            run_id: Run identifier returned by ``run``/``start_run``.

        Returns:
            AgentRunStatus with normalized status and metadata.
        """
        resp = await self._request("GET", f"/runs/{run_id}")
        return AgentRunStatus.from_dict(_extract_run_payload(resp))

    async def get_run(self, run_id: str) -> AgentRunStatus:
        """Alias for ``run_status`` (§20 naming, async)."""
        return await self.run_status(run_id)

    async def list(self) -> list[dict[str, Any]]:
        """List agents registered in the tenant (async).

        Returns:
            List of agent dicts from ``GET /api/v1/agents``.
        """
        resp = await self._request("GET", "")
        data = resp.get("data", resp)
        rows = data.get("agents") if isinstance(data, dict) else None
        if isinstance(rows, list):
            return rows
        if isinstance(data, list):
            return data
        return []


__all__ = [
    "AgentRunHandle",
    "AgentRunStatus",
    "AgentsClient",
    "AsyncAgentsClient",
]
