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
import random
import re
import secrets
import time
import warnings
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, Optional, TypeVar

import httpx

from .constants import (
    IDEMPOTENT_METHODS,
    MAX_RETRIES,
    RETRY_AFTER_MAX,
    RETRY_BASE_DELAY,
    RETRY_MAX_DELAY,
    RETRY_STATUSES,
    RETRYABLE_METHODS,
    SDK_HEADERS,
    SDK_VERSION,
)
from .exceptions import CloySdkWarning
from .redaction import redact_secrets

logger = logging.getLogger(__name__)

E = TypeVar("E", bound=Exception)
ErrorFactory = Callable[[str, int, Any], E]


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
    headers: dict[str, str] = {**SDK_HEADERS, "X-Cloy-Request-Id": req_id}
    if extra:
        headers.update(extra)
    if method in IDEMPOTENT_METHODS:
        headers["Idempotency-Key"] = secrets.token_urlsafe(24)
    return headers, req_id


def should_retry(method: str, status: int, *, explicit_idempotency_key: bool = False) -> bool:
    """True only for 429/503 on idempotent calls (or calls with a caller-supplied key)."""
    if status not in RETRY_STATUSES:
        return False
    return method.upper() in RETRYABLE_METHODS or explicit_idempotency_key


def parse_retry_after(value: str) -> Optional[float]:
    """Parse ``Retry-After`` (delta-seconds or HTTP-date) into seconds, or None."""
    value = (value or "").strip()
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        try:
            when = parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        seconds = (when - datetime.now(timezone.utc)).total_seconds()
    if seconds != seconds or seconds < 0:  # NaN or negative
        return 0.0
    return min(seconds, RETRY_AFTER_MAX)


def retry_delay(attempt: int, resp: Optional[httpx.Response] = None) -> float:
    """Delay before retry ``attempt`` (0-based).

    A server ``Retry-After`` wins; otherwise full-jitter exponential backoff
    (uniform in ``[0, min(cap, base * 2**attempt)]``).
    """
    if resp is not None:
        hinted = parse_retry_after(resp.headers.get("Retry-After", ""))
        if hinted is not None:
            return hinted
    ceiling = min(RETRY_MAX_DELAY, RETRY_BASE_DELAY * (2**attempt))
    return random.uniform(0.0, ceiling)  # noqa: S311 - jitter, not security


def _parse_version(value: str) -> Optional[tuple[int, ...]]:
    parts: list[int] = []
    for piece in value.strip().lstrip("vV").split("."):
        digits = re.match(r"\d+", piece)
        if not digits:
            break
        parts.append(int(digits.group()))
    return tuple(parts) if parts else None


SdkWarningHandler = Callable[[str, str, str], None]
_warning_handler: Optional[SdkWarningHandler] = None


def set_sdk_warning_handler(handler: Optional[SdkWarningHandler]) -> None:
    """Install (or clear with ``None``) a process-wide callback ``(kind, value, url)``.

    ``kind`` is ``deprecation``, ``sunset`` or ``min_sdk_version``.
    """
    global _warning_handler
    _warning_handler = handler


def emit_sdk_signals(
    resp: httpx.Response,
    on_warning: Optional[SdkWarningHandler] = None,
) -> None:
    """Surface backend deprecation / upgrade headers; never raises.

    Reads ``Deprecation``, ``Sunset`` and ``X-Cloy-Min-SDK-Version`` and reports
    each through ``warnings.warn`` (``CloySdkWarning``) and the optional callbacks.
    """
    try:
        url = str(resp.request.url.path) if resp.request is not None else ""
    except RuntimeError:
        url = ""
    found: list[tuple[str, str, str]] = []
    dep = resp.headers.get("Deprecation")
    if dep:
        found.append(("deprecation", dep, f"{url} is deprecated (Deprecation: {dep})"))
    sunset = resp.headers.get("Sunset")
    if sunset:
        found.append(("sunset", sunset, f"{url} will be removed on {sunset} (Sunset)"))
    min_ver = resp.headers.get("X-Cloy-Min-SDK-Version")
    if min_ver:
        have, need = _parse_version(SDK_VERSION), _parse_version(min_ver)
        if need is not None and have is not None and have < need:
            found.append((
                "min_sdk_version",
                min_ver,
                f"cloy-sdk {SDK_VERSION} is older than the minimum supported version {min_ver}; upgrade",
            ))
    for kind, value, message in found:
        message = redact_secrets(message)
        try:
            warnings.warn(message, CloySdkWarning, stacklevel=3)
        except Exception:  # warnings configured as errors must not break calls
            logger.debug("sdk warning suppressed: %s", message)
        for cb in (on_warning, _warning_handler):
            if cb is None:
                continue
            try:
                cb(kind, value, url)
            except Exception as exc:
                logger.error("[cloy-sdk] warning callback raised: %s", redact_secrets(str(exc)))


def request_with_retries(
    http: httpx.Client,
    method: str,
    url: str,
    *,
    json_body: Any = None,
    params: Optional[dict[str, str]] = None,
    headers: Optional[dict[str, str]] = None,
    error_factory: ErrorFactory[Any],
    timeout: Optional[float] = None,
    explicit_idempotency_key: bool = False,
    on_warning: Optional[SdkWarningHandler] = None,
) -> httpx.Response:
    """Send one HTTP request, retrying 429/503 only for idempotent calls.

    Backoff is jittered and honours ``Retry-After``. The final response is
    always returned; timeout and network failures raise ``error_factory``
    immediately (no blind retry of a request that may have been processed).

    Args:
        http: Shared ``httpx.Client``.
        method: HTTP method.
        url: Absolute URL path (resolved against the client's base_url).
        json_body: Optional JSON-serializable request body.
        params: Optional query params.
        headers: Per-request headers (from ``build_request_headers``).
        error_factory: ``(message, status_code, body) -> Exception``.
        timeout: Optional per-request timeout in seconds (overrides the client's).
        explicit_idempotency_key: True when the caller supplied the key, which
            makes a POST safe to retry.
        on_warning: Optional deprecation / upgrade callback.

    Returns:
        The last ``httpx.Response`` received.
    """
    extra: dict[str, Any] = {} if timeout is None else {"timeout": timeout}
    resp: httpx.Response
    for attempt in range(MAX_RETRIES + 1):
        try:
            resp = http.request(
                method, url, json=json_body, params=params, headers=headers, **extra
            )
        except httpx.TimeoutException as e:
            raise error_factory(f"Request timed out: {e}", 0, None) from e
        except httpx.RequestError as e:
            raise error_factory(f"Network error: {e}", 0, None) from e

        emit_sdk_signals(resp, on_warning)
        if attempt == MAX_RETRIES or not should_retry(
            method, resp.status_code, explicit_idempotency_key=explicit_idempotency_key
        ):
            return resp
        time.sleep(retry_delay(attempt, resp))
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
    timeout: Optional[float] = None,
    explicit_idempotency_key: bool = False,
    on_warning: Optional[SdkWarningHandler] = None,
) -> httpx.Response:
    """Async variant of ``request_with_retries`` (``httpx.AsyncClient``)."""
    extra: dict[str, Any] = {} if timeout is None else {"timeout": timeout}
    resp: httpx.Response
    for attempt in range(MAX_RETRIES + 1):
        try:
            resp = await http.request(
                method, url, json=json_body, params=params, headers=headers, **extra
            )
        except httpx.TimeoutException as e:
            raise error_factory(f"Request timed out: {e}", 0, None) from e
        except httpx.RequestError as e:
            raise error_factory(f"Network error: {e}", 0, None) from e

        emit_sdk_signals(resp, on_warning)
        if attempt == MAX_RETRIES or not should_retry(
            method, resp.status_code, explicit_idempotency_key=explicit_idempotency_key
        ):
            return resp
        await asyncio.sleep(retry_delay(attempt, resp))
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
