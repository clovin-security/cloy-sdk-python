"""
Shared HTTP request/response helpers for cloy-sdk clients.

Centralizes per-call headers (request id + idempotency key), the bounded
transient-retry loop, and JSON body parsing so every client fails closed
on invalid success bodies instead of inventing empty dicts
(MUST zero-fallback).

Functions:
    build_request_headers: Fresh per-call headers + generated request id.
    request_with_retries: Sync HTTP request with bounded retry on 429/5xx.
    async_request_with_retries: Async variant of ``request_with_retries``.
    parse_response_json: Decode an httpx response body to a dict.
"""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import time
from typing import Any, Callable, Optional, TypeVar

import httpx

from .constants import (
    IDEMPOTENT_METHODS,
    MAX_RETRIES,
    RETRY_BASE_DELAY,
    RETRY_STATUSES,
)

logger = logging.getLogger(__name__)

E = TypeVar("E", bound=Exception)
ErrorFactory = Callable[[str, int, dict[str, Any]], E]


def build_request_headers(
    method: str,
    *,
    extra: Optional[dict[str, str]] = None,
) -> tuple[dict[str, str], str]:
    """Build fresh per-request headers and return them with the request id.

    Every request gets a new ``X-Cloy-Request-Id``; idempotent methods
    (POST/PUT/PATCH) also get a fresh ``Idempotency-Key`` so retries never
    double-execute.

    Args:
        method: HTTP method (uppercase).
        extra: Optional extra headers to merge (e.g. ``Accept``).

    Returns:
        ``(headers, request_id)`` — caller stores ``request_id`` as
        ``self._last_request_id``.
    """
    req_id = secrets.token_urlsafe(16)
    headers: dict[str, str] = {"X-Cloy-Request-Id": req_id}
    if extra:
        headers.update(extra)
    if method in IDEMPOTENT_METHODS:
        headers["Idempotency-Key"] = secrets.token_urlsafe(24)
    return headers, req_id


def _retry_delay(resp: httpx.Response, delay: float) -> float:
    """Honour ``Retry-After`` (seconds); otherwise exponential backoff ≤60s."""
    retry_after = resp.headers.get("Retry-After", "")
    try:
        return float(retry_after)
    except (ValueError, TypeError):
        return min(delay * 2, 60.0)


def request_with_retries(
    http: httpx.Client,
    method: str,
    url: str,
    *,
    json_body: Any = None,
    params: Optional[dict[str, str]] = None,
    headers: Optional[dict[str, str]] = None,
    error_factory: ErrorFactory[Any],
) -> httpx.Response:
    """Send one HTTP request, retrying transient statuses up to MAX_RETRIES.

    The final response is always returned (success, non-retryable error, or
    last retryable response after ``MAX_RETRIES``) — the caller inspects
    ``resp.is_error`` / parses the body. Timeout and network failures raise
    ``error_factory`` immediately.

    Args:
        http: Shared ``httpx.Client``.
        method: HTTP method.
        url: Absolute URL path (resolved against the client's base_url).
        json_body: Optional JSON-serializable request body.
        params: Optional query params.
        headers: Per-request headers (from ``build_request_headers``).
        error_factory: ``(message, status_code, body) -> Exception`` used to
            wrap timeout/network failures.

    Returns:
        The last ``httpx.Response`` received.
    """
    delay = RETRY_BASE_DELAY
    resp: httpx.Response
    for attempt in range(MAX_RETRIES + 1):
        try:
            resp = http.request(
                method, url, json=json_body, params=params, headers=headers
            )
        except httpx.TimeoutException as e:
            raise error_factory(f"Request timed out: {e}", 0, None) from e
        except httpx.RequestError as e:
            raise error_factory(f"Network error: {e}", 0, None) from e

        if resp.status_code not in RETRY_STATUSES or attempt == MAX_RETRIES:
            return resp

        delay = _retry_delay(resp, delay)
        time.sleep(delay)
    return resp  # pragma: no cover - loop always returns


async def async_request_with_retries(
    http: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    json_body: Any = None,
    params: Optional[dict[str, str]] = None,
    headers: Optional[dict[str, str]] = None,
    error_factory: ErrorFactory[Any],
) -> httpx.Response:
    """Async variant of ``request_with_retries`` (``httpx.AsyncClient``)."""
    delay = RETRY_BASE_DELAY
    resp: httpx.Response
    for attempt in range(MAX_RETRIES + 1):
        try:
            resp = await http.request(
                method, url, json=json_body, params=params, headers=headers
            )
        except httpx.TimeoutException as e:
            raise error_factory(f"Request timed out: {e}", 0, None) from e
        except httpx.RequestError as e:
            raise error_factory(f"Network error: {e}", 0, None) from e

        if resp.status_code not in RETRY_STATUSES or attempt == MAX_RETRIES:
            return resp

        delay = _retry_delay(resp, delay)
        await asyncio.sleep(delay)
    return resp  # pragma: no cover - loop always returns


def parse_response_json(
    resp: httpx.Response,
    *,
    include_text_detail: bool = False,
    error_factory: ErrorFactory[Any] | None = None,
) -> dict[str, Any]:
    """Parse an HTTP response body as JSON with concrete exception types.

    Success (2xx) responses must be a JSON object — invalid or non-object
    bodies raise (never return ``{}``). Error responses may soft-parse so
    callers can extract ``detail`` / ``message`` for typed API errors.

    Args:
        resp: httpx response object (``parse_response_json`` / client ``_request``).
        include_text_detail: When True and an error body is not JSON, return
            ``{"detail": resp.text[:500]}`` for message extraction.
        error_factory: Optional ``(message, status_code, response) -> Exception``
            used to wrap invalid success bodies (e.g. ``CloyApiError``).

    Returns:
        Parsed JSON object when the body is a dict.

    Raises:
        ValueError: Invalid success JSON when ``error_factory`` is None.
        Exception: Whatever ``error_factory`` raises for invalid success JSON.
    """
    try:
        data = resp.json()
    except (json.JSONDecodeError, ValueError) as exc:
        logger.warning(
            "Non-JSON response body status=%s content_type=%s: %s",
            resp.status_code,
            resp.headers.get("content-type", ""),
            exc,
        )
        if resp.is_success:
            raw = (resp.text or "")[:500]
            message = f"Invalid JSON response (status={resp.status_code}): {exc}"
            if error_factory is not None:
                raise error_factory(message, resp.status_code, {"raw": raw}) from exc
            raise ValueError(message) from exc
        if include_text_detail:
            return {"detail": (resp.text or "")[:500]}
        return {"detail": resp.reason_phrase or f"HTTP {resp.status_code}"}

    if isinstance(data, dict):
        return data

    logger.warning(
        "JSON response was not an object status=%s type=%s",
        resp.status_code,
        type(data).__name__,
    )
    if resp.is_success:
        raw = (resp.text or "")[:500]
        message = (
            f"JSON response was not an object "
            f"(status={resp.status_code}, type={type(data).__name__})"
        )
        if error_factory is not None:
            raise error_factory(message, resp.status_code, {"raw": raw}) from None
        raise ValueError(message)
    if include_text_detail:
        return {"detail": (resp.text or "")[:500]}
    return {"detail": f"Unexpected JSON type: {type(data).__name__}"}
