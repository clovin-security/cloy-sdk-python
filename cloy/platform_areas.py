"""API-key access decisions for the platform areas that had no SDK client, plus the guarded client for them.

Decision (2026-12-10): a key may *read* posture and inventory, and may *run* scans, assessments and workflows from CI.
Administration of people, billing, mailboxes, response actions and policies stays in the dashboard (UI-only).
The server still applies the key owner's permissions on every call; this table decides what the SDK offers.

Access levels:
    read     GET only.
    run      GET and POST only (start a scan, upload evidence, trigger a workflow). No PUT, PATCH or DELETE.
    ui-only  No SDK client. Building one raises CloyNotSupportedError and sends nothing.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Any, Mapping, Optional
from urllib.parse import unquote

import httpx

from .auth import build_auth_headers
from .constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, SDK_HEADERS
from .exceptions import CloyApiError, CloyNotSupportedError


@dataclass(frozen=True)
class PlatformArea:
    """One platform area and what an API key may do in it."""

    key: str
    row: str
    label: str
    access: str
    prefixes: tuple[str, ...]
    reason: str

    @property
    def methods(self) -> tuple[str, ...]:
        if self.access == "read":
            return ("GET",)
        if self.access == "run":
            return ("GET", "POST")
        return ()


_API = "/api/v1"

PLATFORM_AREAS: Mapping[str, PlatformArea] = {
    a.key: a
    for a in (
        PlatformArea(
            "post_quantum", "SDK-066", "Post-quantum readiness", "read", (f"{_API}/post-quantum",),
            "Crypto inventory and readiness are useful in a CI gate; changes are made in the dashboard.",
        ),
        PlatformArea(
            "data_security", "SDK-067", "Data security", "read", (f"{_API}/data-security",),
            "Inventory, labels and exposure can be read by scripts; policy and labelling changes stay in the dashboard.",
        ),
        PlatformArea(
            "agent_assurance", "SDK-068", "Agent assurance, governance, AI-SPM, AI usage control", "read",
            (f"{_API}/agent-assurance", f"{_API}/agent-governance", f"{_API}/ai-spm", f"{_API}/ai-usage-control"),
            "Posture and evidence can be read; governance advice is advice only and usage policies are set in the dashboard.",
        ),
        PlatformArea(
            "email_browser_security", "SDK-069", "Browser and email security", "ui-only", (),
            "Mailbox connections, mail content and policy are administered by workspace admins in the dashboard; "
            "inbound mail integrations and the browser extension use their own tokens.",
        ),
        PlatformArea(
            "asvm", "SDK-070", "ASVM", "run", (f"{_API}/asvm", f"{_API}/ctem"),
            "Attack-surface scans and exposure reads are a normal CI and scheduler use.",
        ),
        PlatformArea(
            "compliance", "SDK-071", "Compliance, risk, evidence, reports", "run",
            (f"{_API}/compliance", f"{_API}/domains/risk-management", f"{_API}/evidence", f"{_API}/reports"),
            "Pipelines upload evidence, start assessments and pull reports.",
        ),
        PlatformArea(
            "workflows", "SDK-072", "Workflows and missions", "run",
            (f"{_API}/workflows", f"{_API}/missions", f"{_API}/tasks"),
            "Pipelines trigger workflows and missions and read their results.",
        ),
        PlatformArea(
            "soc_and_domains", "SDK-073", "SOC, domain personas, OT, cyber insurance, resilience", "ui-only", (),
            "These consoles carry human approval gates (response actions, claims, policies). "
            "Machine access to the personas goes through AgentsClient.",
        ),
        PlatformArea(
            "org_and_billing", "SDK-074", "Org, services, subscription, migrations", "ui-only", (),
            "Members, billing, service agreements and migrations are administered by people in the dashboard, not by keys.",
        ),
    )
}

_BAD_PATH = re.compile(r"[\\?#\s]")


def api_key_access_table() -> list[dict[str, Any]]:
    """The decision table, sorted by SDK row, for docs and for callers that want to check access up front."""
    return [
        {
            "row": a.row,
            "area": a.key,
            "label": a.label,
            "access": a.access,
            "prefixes": list(a.prefixes),
            "reason": a.reason,
        }
        for a in sorted(PLATFORM_AREAS.values(), key=lambda a: a.row)
    ]


def _checked_path(area: PlatformArea, path: str) -> str:
    """Return the full API path, or raise ValueError if it leaves the area's route prefixes."""
    raw = str(path or "")
    if not raw.startswith("/") or _BAD_PATH.search(raw):
        raise ValueError(f"Invalid path {raw!r}: must start with '/' and carry no query, fragment or backslash")
    decoded = unquote(unquote(raw))
    if _BAD_PATH.search(decoded) or "//" in decoded or any(seg in ("..", ".") for seg in decoded.split("/")):
        raise ValueError(f"Invalid path {raw!r}: dot segments and empty segments are not allowed")
    full = f"{_API}{raw}"
    for prefix in area.prefixes:
        if full == prefix or full.startswith(prefix + "/"):
            return full
    raise ValueError(f"Path {raw!r} is outside the {area.key} area ({', '.join(p[len(_API):] for p in area.prefixes)})")


class PlatformAreaClient:
    """Guarded client for one platform area.

    Usage:
        client = PlatformAreaClient("asvm", api_key="cloy_live_...")
        client.post("/asvm/scans", json_body={"target": "example.com"})
        client.get("/asvm/scans/abc")

    Paths are relative to /api/v1 and must stay inside the area's route prefixes. The tenant always comes from the
    credential; the client has no tenant parameter.
    """

    def __init__(
        self,
        area: str,
        *,
        bearer_token: str = "",
        api_key: str = "",
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        spec = PLATFORM_AREAS.get(area)
        if spec is None:
            raise ValueError(f"Unknown platform area {area!r}; known areas: {', '.join(sorted(PLATFORM_AREAS))}")
        if spec.access == "ui-only":
            raise CloyNotSupportedError(
                f"{spec.label} ({area}) is not available with an API key: it is managed in the dashboard. {spec.reason}"
            )
        if not bearer_token and not api_key:
            raise ValueError("PlatformAreaClient requires bearer_token or api_key")
        self._area = spec
        self._auth_headers = build_auth_headers(bearer_token=bearer_token or None, api_key=api_key or None)
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._transport = transport

    @property
    def area(self) -> PlatformArea:
        return self._area

    def get(self, path: str, *, params: Optional[Mapping[str, Any]] = None) -> Any:
        """GET a path inside the area."""
        return self._request("GET", path, params=params)

    def post(self, path: str, *, json_body: Optional[Mapping[str, Any]] = None) -> Any:
        """POST to a path inside the area (run-level areas only)."""
        return self._request("POST", path, json_body=json_body)

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Mapping[str, Any]] = None,
        json_body: Optional[Mapping[str, Any]] = None,
    ) -> Any:
        if method not in self._area.methods:
            raise CloyNotSupportedError(
                f"{method} is not available with an API key in {self._area.label}: "
                f"this area allows {' and '.join(self._area.methods)} only"
            )
        full = _checked_path(self._area, path)
        headers = {"Content-Type": "application/json", **SDK_HEADERS, **self._auth_headers}
        if method == "POST":
            headers["Idempotency-Key"] = str(uuid.uuid4())
        with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
            response = client.request(
                method,
                f"{self._base_url}{full}",
                headers=headers,
                params=dict(params) if params else None,
                json=dict(json_body) if json_body is not None else None,
            )
        try:
            body = response.json() if response.content else {}
        except (ValueError, TypeError):
            body = {"detail": (response.text or "")[:240]}
        if response.status_code >= 400:
            detail = body.get("detail") if isinstance(body, dict) else None
            message = str(detail or f"{self._area.label} {method} {path} failed")[:240]
            raise CloyApiError(message, status_code=response.status_code, response=body)
        return body
