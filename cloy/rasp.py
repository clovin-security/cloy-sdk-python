"""
RaspSensorClient — thin RASP remote sensor transport (`/api/v1/rasp/*`).

Register, telemetry ingest, policy fetch, and backend evaluate helpers for
language-specific sensors and sidecars. Does not install in-process hooks.

Event payloads follow backend ``rasp.core.schemas.RaspEvent`` (snake_case JSON).
Extra top-level keys are rejected by the backend (``extra="forbid"``) — put
SOC fields under ``metadata``.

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

import logging
import time
import uuid
from dataclasses import dataclass
from typing import Any, Mapping, Optional

import httpx

from .auth import build_auth_headers
from .constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, USER_AGENT
from .entitlements import format_entitlement_http_error
from .exceptions import CloyApiError

BASE_PATH = "/api/v1/rasp"
logger = logging.getLogger(__name__)

_RASP_STATUS_HINTS = {
    401: "Unauthorized — valid JWT required for RASP APIs",
    403: "Forbidden — rasp module not entitled (fail-closed)",
    404: "Not found — RASP resource missing",
    422: "Unprocessable entity — check RASP request schema",
}


@dataclass
class RaspRegisterRequest:
    """Registration payload for POST /agents/register.

    ``tenant_id`` is accepted for API compat but never sent — tenant is
    JWT-scoped only (MUST §12).
    """

    agent_id: str
    application: str
    language: str
    environment: str = ""
    version: str = ""
    mode: str = "monitor"
    tenant_id: str = ""
    metadata: Optional[dict[str, Any]] = None


class RaspApiError(CloyApiError):
    """RASP HTTP error with optional missing-module hint."""

    def __init__(
        self,
        message: str,
        status_code: int = 0,
        missing_module: Optional[str] = None,
        response: Any = None,
    ) -> None:
        super().__init__(message, status_code=status_code, response=response)
        self.missing_module = missing_module


def build_dlp_rasp_event(
    *,
    agent_id: str,
    decision: str,
    findings: Optional[list[Mapping[str, Any]]] = None,
    channel: str = "unknown",
    hook_point: str = "",
    url: str = "",
    site: str = "",
    source: str = "endpoint_sensor",
    mode: str = "monitor",
    event_id: str = "",
    metadata: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Build a ``data_exfiltration`` RaspEvent from a local DLP verdict."""
    decision_norm = str(decision or "allow").lower()
    is_block = decision_norm in ("block", "redact")
    safe_findings: list[dict[str, Any]] = []
    for finding in findings or []:
        if not isinstance(finding, Mapping):
            continue
        safe_findings.append({k: v for k, v in finding.items() if k != "value"})
    data_classes = sorted(
        {
            str(f.get("subtype") or f.get("type") or "").strip()
            for f in safe_findings
            if f.get("subtype") or f.get("type")
        }
    )
    meta: dict[str, Any] = {
        "source": source,
        "channel": str(channel or "unknown")[:64],
        "action_taken": decision_norm,
        "verdict": decision_norm,
        "site": str(site or ""),
        "enforcement": mode,
        "data_classes": data_classes,
        "findings": safe_findings[:20],
    }
    if metadata:
        meta.update(dict(metadata))
    # Tenant is JWT-scoped — never embed a client override in RASP metadata.
    meta.pop("tenant_id", None)
    meta.pop("tenantId", None)
    return {
        "event_id": str(event_id or uuid.uuid4().hex)[:128],
        "agent_id": agent_id,
        "attack_type": "data_exfiltration",
        "severity": "high" if is_block else "medium",
        "action": "block" if is_block else "monitor",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "hook_point": str(hook_point or channel or "client_dlp")[:256],
        "url": str(url)[:2048] if url else None,
        "confidence": 0.9,
        "blocked": is_block,
        "metadata": meta,
    }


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
            try:
                body: Any = resp.json()
            except (ValueError, TypeError):
                body = {"detail": (resp.text or "")[:240]}
            message, missing = format_entitlement_http_error(
                resp.status_code,
                f"RASP {method} {path}",
                body,
                _RASP_STATUS_HINTS,
            )
            if missing:
                logger.warning("RaspSensorClient: %s", message)
            raise RaspApiError(
                message,
                status_code=resp.status_code,
                missing_module=missing,
                response=body,
            )
        if not resp.content:
            return {}
        data = resp.json()
        return data if isinstance(data, dict) else {}

    def register(self, req: RaspRegisterRequest) -> dict[str, Any]:
        """POST /agents/register — never forwards client tenant_id (MUST §12)."""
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
        # tenant_id intentionally omitted — JWT-scoped only.
        if req.metadata:
            meta = dict(req.metadata)
            meta.pop("tenant_id", None)
            meta.pop("tenantId", None)
            body["metadata"] = meta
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

    def list_policies(self) -> dict[str, Any]:
        """GET /policies — tenant from JWT only (MUST §12); no client override."""
        return self._request("GET", "/policies", params={"enabled": "true"})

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

    def report_dlp_verdict(
        self,
        *,
        agent_id: str,
        decision: str,
        findings: Optional[list[Mapping[str, Any]]] = None,
        channel: str = "unknown",
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Build + ingest a single DLP verdict as ``data_exfiltration``."""
        event = build_dlp_rasp_event(
            agent_id=agent_id,
            decision=decision,
            findings=findings,
            channel=channel,
            **kwargs,
        )
        return self.ingest_telemetry(agent_id=agent_id, events=[event])
