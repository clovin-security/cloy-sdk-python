"""
PersonasClient — Agent Persona Discovery

Lists the built-in agent personas available to the tenant (id, name,
description, capabilities, required fields). Personas are the pre-built
agents the SDK wraps into provider-native tool formats.

Usage:
    from cloy import PersonasClient
    client = PersonasClient(api_key="cloy_live_...")
    personas = client.list()

    async with AsyncPersonasClient(api_key="cloy_live_...") as client:
        personas = await client.list()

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
class PersonaInfo:
    """One built-in agent persona from the discovery catalog.

    Attributes:
        id: Persona slug (e.g. ``pentester``, ``secOpsManager``).
        name: Display name.
        description: Short persona description.
        icon: UI icon id.
        requiresTarget: True when runs require a target argument.
        capabilities: Capability tags (e.g. MITRE ATT&CK tactics).
        fields: Required configuration fields for persona runs.
        integrations: Integration identifiers the persona can use.
    """

    id: str
    name: str
    description: str = ""
    icon: str = ""
    requiresTarget: bool = False
    capabilities: list[str] = field(default_factory=list)
    fields: list[dict[str, Any]] = field(default_factory=list)
    integrations: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "PersonaInfo":
        return cls(
            id=str(d.get("id") or ""),
            name=str(d.get("name") or d.get("displayName") or ""),
            description=str(d.get("description") or ""),
            icon=str(d.get("icon") or ""),
            requiresTarget=bool(d.get("requiresTarget", False)),
            capabilities=[str(c) for c in (d.get("capabilities") or [])],
            fields=list(d.get("fields") or []),
            integrations=[str(i) for i in (d.get("integrations") or [])],
        )


def _parse_personas(resp: dict[str, Any]) -> list[PersonaInfo]:
    data = resp.get("data", resp)
    rows = data.get("personas") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        return []
    return [PersonaInfo.from_dict(row) for row in rows if isinstance(row, dict)]


class PersonasClient:
    """Sync client for agent persona discovery.

    Usage:
        client = PersonasClient(api_key="cloy_live_...")
        personas = client.list()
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
        """Initialize the PersonasClient.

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

    def __enter__(self) -> "PersonasClient":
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

    def list(self) -> list[PersonaInfo]:
        """List all built-in agent personas available to the tenant.

        Returns:
            List of PersonaInfo entries.
        """
        resp = self._request("GET", "/personas")
        return _parse_personas(resp)

    def get(self, persona_id: str) -> PersonaInfo:
        """Get a single persona's requirements/metadata.

        Args:
            persona_id: Persona slug (e.g. ``pentester``).

        Returns:
            PersonaInfo for the persona.
        """
        resp = self._request("GET", "/personas", params={"personaId": persona_id})
        data = resp.get("data", resp)
        row = data.get("persona") if isinstance(data, dict) else None
        if not isinstance(row, dict):
            raise CloyApiError("Persona not found", 404, resp)
        return PersonaInfo.from_dict(row)


class AsyncPersonasClient:
    """Async client for agent persona discovery.

    Usage:
        async with AsyncPersonasClient(api_key="cloy_live_...") as client:
            personas = await client.list()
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
        """Initialize the AsyncPersonasClient. See PersonasClient for args."""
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

    async def __aenter__(self) -> "AsyncPersonasClient":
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

    async def list(self) -> list[PersonaInfo]:
        """List all built-in agent personas available to the tenant (async).

        Returns:
            List of PersonaInfo entries.
        """
        resp = await self._request("GET", "/personas")
        return _parse_personas(resp)

    async def get(self, persona_id: str) -> PersonaInfo:
        """Get a single persona's requirements/metadata (async).

        Args:
            persona_id: Persona slug (e.g. ``pentester``).

        Returns:
            PersonaInfo for the persona.
        """
        resp = await self._request(
            "GET", "/personas", params={"personaId": persona_id}
        )
        data = resp.get("data", resp)
        row = data.get("persona") if isinstance(data, dict) else None
        if not isinstance(row, dict):
            raise CloyApiError("Persona not found", 404, resp)
        return PersonaInfo.from_dict(row)


__all__ = [
    "AsyncPersonasClient",
    "PersonaInfo",
    "PersonasClient",
]
