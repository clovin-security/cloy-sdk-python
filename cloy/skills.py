"""
SkillsClient — Persona Skill Listing and Content

Fetches the materialized markdown skills shipped with each built-in agent
persona. ``list_skills`` returns frontmatter metadata; ``get_skill`` returns
parsed frontmatter plus the markdown body — the content a developer feeds a
custom sub-agent or wraps into a provider-native tool format.

Usage:
    from cloy import SkillsClient
    client = SkillsClient(api_key="cloy_live_...")
    skills = client.list_skills("pentester")
    skill = client.get_skill("pentester", "waf_bypass")

    async with AsyncSkillsClient(api_key="cloy_live_...") as client:
        skills = await client.list_skills("pentester")

Note:
    Base URL: /api/v1/agents
    Auth:     X-Cloy-Api-Key (cloy_live_* / cloy_test_*) or Bearer JWT.
              Requires ``agents:read`` / ``agents:view`` key permissions.
"""

from __future__ import annotations

import time

import httpx
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .auth import build_auth_headers
from .constants import (
    DEFAULT_BASE_URL,
    DEFAULT_TIMEOUT,
    SDK_HEADERS,
)
from .exceptions import CloyApiError
from .http_utils import (
    async_request_with_retries,
    build_request_headers,
    parse_response_json,
    request_with_retries,
)


@dataclass
class SkillInfo:
    """One materialized persona skill (metadata; ``body`` set on get_skill).

    Attributes:
        name: Skill file stem (e.g. ``waf_bypass``).
        description: Frontmatter description.
        subagent: Sub-agent id the skill targets.
        allowedTools: Tool names the skill is permitted to invoke.
        tags: Free-form frontmatter tags.
        frameworks: Framework tags (OWASP/MITRE/etc.).
        version: Frontmatter version string.
        maturity: Frontmatter maturity (stable/draft/deprecated/beta).
        kbNamespace: Knowledge-base namespace for RAG enrichment.
        kbTopics: Knowledge-base topic hints.
        frontmatter: Raw parsed frontmatter dict (get_skill only).
        body: Markdown body without frontmatter (get_skill only).
    """

    name: str
    description: str = ""
    subagent: str = ""
    allowedTools: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    version: str = ""
    maturity: str = ""
    kbNamespace: str = ""
    kbTopics: list[str] = field(default_factory=list)
    frontmatter: dict[str, Any] = field(default_factory=dict)
    body: str = ""

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "SkillInfo":
        raw_fm = d.get("frontmatter")
        fm: dict[str, Any] = raw_fm if isinstance(raw_fm, dict) else {}
        allowed = (
            d.get("allowedTools")
            or d.get("allowed_tools")
            or fm.get("allowed_tools")
            or fm.get("allowed-tools")
            or []
        )
        return cls(
            name=str(d.get("name") or fm.get("name") or ""),
            description=str(d.get("description") or fm.get("description") or ""),
            subagent=str(d.get("subagent") or fm.get("subagent") or ""),
            allowedTools=[str(t) for t in allowed],
            tags=[str(t) for t in (d.get("tags") or fm.get("tags") or [])],
            frameworks=[
                str(f) for f in (d.get("frameworks") or fm.get("frameworks") or [])
            ],
            version=str(d.get("version") or fm.get("version") or ""),
            maturity=str(d.get("maturity") or fm.get("maturity") or ""),
            kbNamespace=str(
                d.get("kbNamespace") or d.get("kb_namespace") or fm.get("kb_namespace") or ""
            ),
            kbTopics=[
                str(t)
                for t in (d.get("kbTopics") or d.get("kb_topics") or fm.get("kb_topics") or [])
            ],
            frontmatter=dict(fm),
            body=str(d.get("body") or ""),
        )


def _parse_skill_list(resp: dict[str, Any]) -> list[SkillInfo]:
    data = resp.get("data", resp)
    rows = data.get("skills") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    return [SkillInfo.from_dict(row) for row in rows if isinstance(row, dict)]


class SkillsClient:
    """Sync client for persona skill listing/content.

    Usage:
        client = SkillsClient(api_key="cloy_live_...")
        skills = client.list_skills("pentester")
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
        """Initialize the SkillsClient.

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

    def __enter__(self) -> "SkillsClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        params: Optional[dict[str, str]] = None,
    ) -> Any:
        url = f"/api/v1/agents{path}"
        extra_headers, req_id = build_request_headers(method, extra=None)
        self._last_request_id = req_id

        if self._on_request:
            self._on_request(method, path, extra_headers)
        start = time.monotonic()

        resp = request_with_retries(
            self._http,
            method,
            url,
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

    def list_skills(self, persona: str) -> list[SkillInfo]:
        """List materialized skills for a persona (metadata only).

        Args:
            persona: Persona slug (e.g. ``pentester``).

        Returns:
            List of SkillInfo entries (no ``body`` — use get_skill for content).
        """
        resp = self._request("GET", f"/skills/{persona}")
        return _parse_skill_list(resp)

    def get_skill(self, persona: str, skill: str) -> SkillInfo:
        """Get one skill's frontmatter and markdown body.

        Args:
            persona: Persona slug (e.g. ``pentester``).
            skill: Skill file stem (e.g. ``waf_bypass``).

        Returns:
            SkillInfo with ``frontmatter`` and ``body`` populated.
        """
        resp = self._request("GET", f"/skills/{persona}/{skill}")
        data = resp.get("data", resp)
        row = data.get("skill") if isinstance(data, dict) else None
        if not isinstance(row, dict):
            raise CloyApiError("Skill not found", 404, resp)
        return SkillInfo.from_dict(row)


class AsyncSkillsClient:
    """Async client for persona skill listing/content.

    Usage:
        async with AsyncSkillsClient(api_key="cloy_live_...") as client:
            skills = await client.list_skills("pentester")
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
        """Initialize the AsyncSkillsClient. See SkillsClient for args."""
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
            headers={**auth_headers, **SDK_HEADERS},
            timeout=self._timeout,
        )

    @property
    def last_request_id(self) -> str:
        """Request ID of the most recent API call."""
        return self._last_request_id

    async def aclose(self) -> None:
        """Close the underlying async HTTP client."""
        await self._http.aclose()

    async def __aenter__(self) -> "AsyncSkillsClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def _request(
        self,
        method: str,
        path: str,
        params: Optional[dict[str, str]] = None,
    ) -> Any:
        url = f"/api/v1/agents{path}"
        extra_headers, req_id = build_request_headers(method, extra=None)
        self._last_request_id = req_id

        if self._on_request:
            self._on_request(method, path, extra_headers)
        start = time.monotonic()

        resp = await async_request_with_retries(
            self._http,
            method,
            url,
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

    async def list_skills(self, persona: str) -> list[SkillInfo]:
        """List materialized skills for a persona (async, metadata only).

        Args:
            persona: Persona slug (e.g. ``pentester``).

        Returns:
            List of SkillInfo entries (no ``body`` — use get_skill for content).
        """
        resp = await self._request("GET", f"/skills/{persona}")
        return _parse_skill_list(resp)

    async def get_skill(self, persona: str, skill: str) -> SkillInfo:
        """Get one skill's frontmatter and markdown body (async).

        Args:
            persona: Persona slug (e.g. ``pentester``).
            skill: Skill file stem (e.g. ``waf_bypass``).

        Returns:
            SkillInfo with ``frontmatter`` and ``body`` populated.
        """
        resp = await self._request("GET", f"/skills/{persona}/{skill}")
        data = resp.get("data", resp)
        row = data.get("skill") if isinstance(data, dict) else None
        if not isinstance(row, dict):
            raise CloyApiError("Skill not found", 404, resp)
        return SkillInfo.from_dict(row)


__all__ = [
    "AsyncSkillsClient",
    "SkillInfo",
    "SkillsClient",
]
