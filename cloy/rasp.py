"""
RaspSensorClient — thin RASP remote sensor transport (`/api/v1/rasp/*`).

Register, telemetry ingest, policy fetch, and backend evaluate helpers for
language-specific sensors and sidecars. Does not install in-process hooks.

Usage:
    from cloy import RaspSensorClient
    sensor = RaspSensorClient(bearer_token="...", agent_token="...")
    sensor.register(
        agent_id="rasp-node-abc",
        application="my-service",
        language="nodejs",
    )
    sensor.ingest_telemetry(agent_id="rasp-node-abc", events=[...])
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

import httpx

from .auth import build_auth_headers
from .constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, USER_AGENT
from .exceptions import CloyApiError

BASE_PATH = "/api/v1/rasp"


@dataclass
class RaspRegisterRequest:
    """Registration payload for POST /agents/register."""

    agent_id: str
    application: str
    language: str
    environment: str = ""
    version: str = ""
    mode: str = "monitor"
    tenant_id: str = ""
    metadata: Optional[dict[str, Any]] = None


class RaspSensorClient:
    """Thin HTTP client for CLOY RASP backend APIs."""

    def __init__(
        self,
        *,
        bearer_token: str = "",
        api_key: str = "",
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        agent_token: str = "",
    ) -> None:
        if not bearer_token and not api_key:
            raise ValueError("RaspSensorClient requires bearer_token or api_key")
        self._auth_headers = build_auth_headers(
            bearer_token=bearer_token or None,
            api_key=api_key or None,
        )
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._agent_token = agent_token.strip()

    @property
    def agent_token(self) -> str:
        return self._agent_token

    def set_agent_token(self, token: str) -> None:
        self._agent_token = token.strip()

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "User-Agent": USER_AGENT}
        if self._agent_token:
            headers["Authorization"] = f"Bearer {self._agent_token}"
        else:
            headers.update(self._auth_headers)
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[dict[str, Any]] = None,
        params: Optional[dict[str, str]] = None,
    ) -> dict[str, Any]:
        url = f"{self._base_url}{BASE_PATH}{path}"
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.request(
                method,
                url,
                headers=self._headers(),
                json=json_body,
                params=params,
            )
        if resp.status_code >= 400:
            detail = resp.text[:240]
            raise CloyApiError(f"RASP API {method} {path} failed ({resp.status_code}): {detail}")
        if not resp.content:
            return {}
        data = resp.json()
        return data if isinstance(data, dict) else {}

    def register(self, req: RaspRegisterRequest) -> dict[str, Any]:
        """POST /agents/register."""
        body: dict[str, Any] = {
            "agent_id": req.agent_id,
            "application": req.application,
            "language": req.language,
            "mode": req.mode,
        }
        if req.environment:
            body["environment"] = req.environment
        if req.version:
            body["version"] = req.version
        if req.tenant_id:
            body["tenant_id"] = req.tenant_id
        if req.metadata:
            body["metadata"] = req.metadata
        data = self._request("POST", "/agents/register", json_body=body)
        token = str(data.get("agent_token") or "").strip()
        if token:
            self._agent_token = token
        return data

    def ingest_telemetry(self, agent_id: str, events: list[dict[str, Any]]) -> dict[str, Any]:
        """POST /telemetry."""
        return self._request(
            "POST",
            "/telemetry",
            json_body={"agent_id": agent_id, "events": events},
        )

    def list_policies(self, tenant_id: str = "") -> dict[str, Any]:
        """GET /policies."""
        params = {"tenant_id": tenant_id} if tenant_id else None
        return self._request("GET", "/policies", params=params)

    def evaluate_tool_call(
        self,
        tool_name: str,
        arguments: Optional[dict[str, Any]] = None,
        *,
        model: str = "",
        mcp_server: str = "",
        run_id: str = "",
        session: str = "",
    ) -> dict[str, Any]:
        """POST /ai/tool-call/evaluate."""
        body: dict[str, Any] = {
            "tool_name": tool_name,
            "arguments": dict(arguments or {}),
        }
        if model:
            body["model"] = model
        if mcp_server:
            body["mcp_server"] = mcp_server
        if run_id:
            body["run_id"] = run_id
        if session:
            body["session"] = session
        return self._request("POST", "/ai/tool-call/evaluate", json_body=body)

    def analyze_prompt(self, text: str, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        """POST /ai/prompt/analyze."""
        body: dict[str, Any] = {"text": text[:8000]}
        if context:
            body["context"] = context
        return self._request("POST", "/ai/prompt/analyze", json_body=body)
