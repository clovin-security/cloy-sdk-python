"""
Shared HTTP response helpers for cloy-sdk clients.

Centralizes JSON body parsing so every client fails closed on invalid
success bodies instead of inventing empty dicts (MUST zero-fallback).

Functions:
    parse_response_json: Decode an httpx response body to a dict.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Callable, TypeVar

import httpx

logger = logging.getLogger(__name__)

E = TypeVar("E", bound=Exception)
ErrorFactory = Callable[[str, int, dict[str, Any]], E]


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
