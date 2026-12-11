"""
HTTP Middleware Helpers for Clovin Security Integration Plugins

Provides framework-agnostic helpers plus Flask decorators and FastAPI/
Starlette middleware for webhook signature validation, rate limiting,
security headers, and request validation.

Parity with ``@cloy/sdk`` ``middleware.ts`` — used by Python ports of
splunk, teams, datadog, pagerduty, servicenow, jira, slack integrations.

Usage:
    from cloy.middleware import (
        validate_target,
        verify_cloy_webhook_signature,
        SecurityHeadersMiddleware,
        RateLimiter,
    )

Note:
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import re
import time
from typing import Any, Awaitable, Callable, Mapping, TypeVar
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

POLL_MS = 15_000
MAX_POLLS = 40
WEBHOOK_MAX_AGE_SECONDS = 900

T = TypeVar("T")

# ---------------------------------------------------------------------------
# Shared helpers (framework-agnostic)
# ---------------------------------------------------------------------------

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

SECURITY_HEADERS_JIRA: dict[str, str] = {
    **SECURITY_HEADERS,
    "X-Frame-Options": "SAMEORIGIN",
}

_CORS_METHODS = "GET, POST, OPTIONS"
_CORS_HEADERS = "Content-Type, Authorization, X-Cloy-Signature"


def validate_target(value: object) -> bool:
    """Return True when *value* is a safe scan/webhook target string.

    Validates that the target:
    - Is a non-empty string under 2048 characters
    - Contains no control characters
    - Is not a private/internal IP or cloud metadata endpoint

    Args:
        value: Target string to validate (URL or identifier).

    Returns:
        True if the target is safe to use.
    """
    if not isinstance(value, str) or not value or len(value) > 2048:
        return False
    if re.search(r"[\x00-\x1f\x7f]", value):
        return False
    if re.match(r"^https?://", value, re.I):
        try:
            host = (urlparse(value).hostname or "").lower()
        except (ValueError, TypeError) as exc:
            logger.warning("validate_target: failed to parse URL host: %s", exc)
            return False
        if re.match(r"^(localhost|127\.|0\.0\.0\.0|::1$)", host):
            return False
        if re.match(r"^10\.", host):
            return False
        if re.match(r"^172\.(1[6-9]|2\d|3[01])\.", host):
            return False
        if re.match(r"^192\.168\.", host):
            return False
        if re.match(r"^169\.254\.", host):
            return False
        if host in ("metadata.google.internal", "metadata.internal", "100.100.100.200"):
            return False
    return True


def safe_err(err: object) -> str:
    """Safely convert an error to a non-sensitive string.

    Strips URLs and long tokens from error messages to avoid leaking
    sensitive information in logs.

    Args:
        err: Exception or error string.

    Returns:
        Sanitized error string (max 200 chars).
    """
    message = err if isinstance(err, str) else (err.args[0] if isinstance(err, BaseException) else str(err))
    if not isinstance(message, str):
        message = str(message)
    message = re.sub(r"https?://\S+", "[url]", message)
    message = re.sub(r"[A-Za-z0-9+/]{40,}", "[token]", message)
    return message[:200]


async def retry(
    fn: Callable[[], Awaitable[T]],
    attempts: int = 3,
    delay_ms: int = 1_000,
) -> T:
    """Retry an async function with exponential backoff.

    Args:
        fn: Async function to retry.
        attempts: Maximum number of attempts.
        delay_ms: Initial delay in milliseconds (doubled each attempt).

    Returns:
        The result of the function.

    Raises:
        RuntimeError: If all attempts are exhausted.
    """
    last: BaseException | None = None
    for i in range(1, attempts + 1):
        try:
            return await fn()
        except Exception as exc:
            last = exc
            if i == attempts:
                raise
            await asyncio.sleep((delay_ms / 1000) * (2 ** (i - 1)))
    raise RuntimeError("retry exhausted") from last


def _cors_origin(allowed: str | None, origin: str | None) -> str | None:
    if not allowed or not origin:
        return None
    origins = {s.strip() for s in allowed.split(",") if s.strip()}
    return origin if origin in origins else None


def cloy_signature_headers(headers: Mapping[str, str]) -> tuple[str | None, str | None]:
    """Pick ``(signature, timestamp)`` from request headers; timestamp is None for a run callback."""
    callback = headers.get("X-Cloy-Signature") or headers.get("x-cloy-signature")
    if callback:
        return callback, None
    registered = headers.get("X-Webhook-Signature") or headers.get("x-webhook-signature")
    return registered, headers.get("X-Webhook-Timestamp") or headers.get("x-webhook-timestamp") or ""


def verify_cloy_webhook_signature(
    raw_body: bytes,
    signature: str | None,
    *,
    secret: str | None = None,
    timestamp: str | None = None,
) -> tuple[bool, str | None]:
    """Verify a Cloy HMAC-SHA256 signature, ``sha256=<hex>`` or bare hex (fail-closed).

    A run callback signs the body (``X-Cloy-Signature``). A registered webhook signs ``<timestamp>.<body>``
    (``X-Webhook-Signature`` with ``X-Webhook-Timestamp``); pass ``timestamp`` for that form.

    Returns ``(ok, error_message)``. Missing secret or signature always fails
    closed — never skip verification based on environment.

    Args:
        raw_body: Raw request body bytes.
        signature: Value of the signature header.
        secret: HMAC secret. Defaults to ``CLOY_WEBHOOK_SECRET`` env var.

    Returns:
        Tuple of (is_valid: bool, error_message: str | None).
    """
    secret = secret if secret is not None else os.environ.get("CLOY_WEBHOOK_SECRET")
    if not secret:
        logger.error("[cloy-webhook] CLOY_WEBHOOK_SECRET not configured — rejecting request")
        return False, "Webhook endpoint unavailable — CLOY_WEBHOOK_SECRET not configured"

    sig = (signature or "").strip().removeprefix("sha256=")
    if not sig:
        return False, "Missing X-Cloy-Signature header"
    content = raw_body
    if timestamp is not None:
        if not timestamp.isdigit() or abs(time.time() - int(timestamp)) > WEBHOOK_MAX_AGE_SECONDS:
            return False, "Webhook timestamp is missing or too old"
        content = f"{timestamp}.".encode() + raw_body
    expected = hmac.new(secret.encode(), content, hashlib.sha256).hexdigest()
    try:
        if not hmac.compare_digest(sig, expected):
            return False, "Invalid webhook signature"
    except (TypeError, ValueError) as exc:
        logger.warning("[cloy-webhook] signature compare failed: %s", exc)
        return False, "Invalid webhook signature"
    return True, None


class RateLimiter:
    """In-memory sliding-window rate limiter keyed by client IP.

    Uses a sliding window approach to track request counts per client
    and enforce limits. Automatically evicts stale entries.

    Usage:
        limiter = RateLimiter(limit=60, window_ms=60_000)
        if limiter.check(client_key):
            # process request
        else:
            # return 429 Too Many Requests

    Args:
        limit: Maximum requests allowed within the window.
        window_ms: Sliding window duration in milliseconds.
        max_map_size: Maximum entries in the rate limit map.
    """

    def __init__(self, limit: int = 60, window_ms: int = 60_000, max_map_size: int = 5_000) -> None:
        self.limit = limit
        self.window_ms = window_ms
        self.max_map_size = max_map_size
        self._counts: dict[str, tuple[int, float]] = {}

    def _client_ip(self, forwarded_for: str | None, remote_addr: str | None) -> str:
        if forwarded_for:
            return forwarded_for.split(",")[0].strip()
        return remote_addr or "?"

    def check(self, client_key: str) -> bool:
        """Check if a request from this client key should be allowed.

        Args:
            client_key: Unique identifier for the client (e.g. IP address).

        Returns:
            True if the request is within the rate limit, False otherwise.
        """
        now = time.monotonic() * 1000
        count, started = self._counts.get(client_key, (0, now))
        if now - started > self.window_ms:
            count, started = 0, now
        count += 1
        self._counts[client_key] = (count, started)
        if len(self._counts) > self.max_map_size:
            stale = [k for k, (_, ts) in self._counts.items() if now - ts > self.window_ms]
            for k in stale:
                del self._counts[k]
        return count <= self.limit

    def client_ip_from_headers(
        self,
        headers: Mapping[str, str],
        remote_addr: str | None = None,
    ) -> str:
        """Extract the client IP from request headers.

        Checks ``X-Forwarded-For`` first, then falls back to ``remote_addr``.

        Args:
            headers: Request headers mapping.
            remote_addr: Optional direct remote address.

        Returns:
            Client IP string.
        """
        fwd = headers.get("X-Forwarded-For") or headers.get("x-forwarded-for")
        return self._client_ip(fwd, remote_addr)


def make_rate_limiter(
    limit: int = 60,
    window_ms: int = 60_000,
    max_map_size: int = 5_000,
) -> RateLimiter:
    """Create a RateLimiter instance with default or custom parameters.

    Args:
        limit: Maximum requests allowed within the window.
        window_ms: Sliding window duration in milliseconds.
        max_map_size: Maximum entries in the rate limit map.

    Returns:
        Configured RateLimiter instance.
    """
    return RateLimiter(limit=limit, window_ms=window_ms, max_map_size=max_map_size)


# ---------------------------------------------------------------------------
# Flask
# ---------------------------------------------------------------------------

def flask_security_headers(jira: bool = False) -> Callable[[Any], Any]:
    """Flask ``before_request`` / ``after_request`` helper — attach to after_request.

    Adds security headers to all responses. Use Jira variant for
    Jira Connect apps which require ``X-Frame-Options: SAMEORIGIN``.

    Args:
        jira: If True, uses ``SAMEORIGIN`` instead of ``DENY`` for ``X-Frame-Options``.

    Returns:
        Flask ``after_request`` decorator function.
    """
    headers = SECURITY_HEADERS_JIRA if jira else SECURITY_HEADERS

    def _apply(response: Any) -> Any:
        for key, value in headers.items():
            response.headers[key] = value
        return response

    return _apply


def flask_cors_headers() -> Callable[[Any], Any]:
    """Flask ``after_request`` CORS helper.

    Reads allowed origins from the ``CORS_ALLOWED_ORIGINS`` environment
    variable (comma-separated). Returns the appropriate CORS headers.

    Returns:
        Flask ``after_request`` decorator function.
    """

    def _apply(response: Any) -> Any:
        from flask import request

        allowed = os.environ.get("CORS_ALLOWED_ORIGINS")
        origin = _cors_origin(allowed, request.headers.get("Origin"))
        if origin:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Methods"] = _CORS_METHODS
        response.headers["Access-Control-Allow-Headers"] = _CORS_HEADERS
        return response

    return _apply


def flask_handle_options() -> Callable[[], Any]:
    """Flask ``before_request`` — respond to OPTIONS with 204.

    Returns:
        Flask ``before_request`` decorator function.
    """

    def _handler() -> Any:
        from flask import request, make_response

        if request.method == "OPTIONS":
            resp = make_response("", 204)
            return flask_cors_headers()(resp)
        return None

    return _handler


def flask_rate_limit(limiter: RateLimiter | None = None) -> Callable[[], Any]:
    """Flask ``before_request`` rate-limit decorator factory.

    Args:
        limiter: Optional RateLimiter instance. Creates a default one if not provided.

    Returns:
        Flask ``before_request`` decorator function that returns 429
        if the client has exceeded the rate limit.
    """
    rl = limiter or make_rate_limiter()

    def _handler() -> Any:
        from flask import request, jsonify, make_response

        ip = rl.client_ip_from_headers(request.headers, request.remote_addr)
        if not rl.check(ip):
            return make_response(jsonify({"error": "Too many requests"}), 429)
        return None

    return _handler


def flask_validate_cloy_webhook() -> Callable[[], Any]:
    """Flask ``before_request`` — verify ``X-Cloy-Signature`` on webhook routes.

    Returns:
        Flask ``before_request`` decorator function that returns 401
        if the webhook signature is invalid, or 503 if the secret
        is not configured.
    """

    def _handler() -> Any:
        from flask import request, jsonify, make_response

        raw = request.get_data(cache=True)
        signature, timestamp = cloy_signature_headers(request.headers)
        ok, err = verify_cloy_webhook_signature(raw, signature, timestamp=timestamp)
        if not ok:
            status = 503 if err and "not configured" in err else 401
            return make_response(jsonify({"error": err or "Invalid webhook signature"}), status)
        return None

    return _handler


# ---------------------------------------------------------------------------
# FastAPI / Starlette
# ---------------------------------------------------------------------------

class SecurityHeadersMiddleware:
    """Starlette middleware — security response headers.

    Adds security headers to all HTTP responses:
    ``X-Content-Type-Options``, ``X-Frame-Options``, ``Referrer-Policy``,
    ``Cache-Control``.

    Usage:
        app.add_middleware(SecurityHeadersMiddleware)

    Args:
        app: ASGI application.
        jira: If True, uses ``SAMEORIGIN`` for ``X-Frame-Options``.
    """

    def __init__(self, app: Any, *, jira: bool = False) -> None:
        self.app = app
        self.headers = SECURITY_HEADERS_JIRA if jira else SECURITY_HEADERS

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_wrapper(message: Any) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                for key, value in self.headers.items():
                    headers.append((key.lower().encode(), value.encode()))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_wrapper)


class CorsMiddleware:
    """Starlette middleware — minimal CORS for integration plugin servers.

    Reads allowed origins from the ``CORS_ALLOWED_ORIGINS`` environment
    variable (comma-separated). Handles CORS preflight (OPTIONS) requests.

    Usage:
        app.add_middleware(CorsMiddleware)

    Args:
        app: ASGI application.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET")
        headers_map = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        origin = headers_map.get("origin")
        allowed = os.environ.get("CORS_ALLOWED_ORIGINS")
        cors_origin = _cors_origin(allowed, origin)

        if method == "OPTIONS":
            resp_headers = [
                (b"access-control-allow-methods", _CORS_METHODS.encode()),
                (b"access-control-allow-headers", _CORS_HEADERS.encode()),
            ]
            if cors_origin:
                resp_headers.append((b"access-control-allow-origin", cors_origin.encode()))
                resp_headers.append((b"vary", b"Origin"))
            await send({"type": "http.response.start", "status": 204, "headers": resp_headers})
            await send({"type": "http.response.body", "body": b""})
            return

        async def send_wrapper(message: Any) -> None:
            if message["type"] == "http.response.start" and cors_origin:
                headers = list(message.get("headers", []))
                headers.append((b"access-control-allow-origin", cors_origin.encode()))
                headers.append((b"vary", b"Origin"))
                headers.append((b"access-control-allow-methods", _CORS_METHODS.encode()))
                headers.append((b"access-control-allow-headers", _CORS_HEADERS.encode()))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_wrapper)


class RateLimitMiddleware:
    """Starlette middleware — IP rate limiting.

    Uses a RateLimiter to track requests per client IP and return 429
    when the rate limit is exceeded.

    Usage:
        limiter = RateLimiter(limit=100, window_ms=60_000)
        app.add_middleware(RateLimitMiddleware, limiter=limiter)

    Args:
        app: ASGI application.
        limiter: Optional RateLimiter instance. Creates a default one if not provided.
    """

    def __init__(self, app: Any, limiter: RateLimiter | None = None) -> None:
        self.app = app
        self.limiter = limiter or make_rate_limiter()

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers_map = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        ip = self.limiter.client_ip_from_headers(headers_map)
        if not self.limiter.check(ip):
            body = b'{"error":"Too many requests"}'
            await send({
                "type": "http.response.start",
                "status": 429,
                "headers": [(b"content-type", b"application/json")],
            })
            await send({"type": "http.response.body", "body": body})
            return

        await self.app(scope, receive, send)


async def fastapi_validate_cloy_webhook(request: Any) -> None:
    """FastAPI dependency — verify Clovin webhook signature.

    Attach to webhook routes to automatically validate the
    ``X-Cloy-Signature`` HMAC-SHA256 header.

    Usage:
        @router.post("/webhook", dependencies=[Depends(fastapi_validate_cloy_webhook)])
        async def handle_webhook(request: Request):
            ...

    Args:
        request: FastAPI Request object.

    Raises:
        HTTPException: 401 if signature is invalid, 503 if secret not configured.
    """
    from fastapi import HTTPException

    raw = await request.body()
    signature, timestamp = cloy_signature_headers(request.headers)
    ok, err = verify_cloy_webhook_signature(raw, signature, timestamp=timestamp)
    if not ok:
        status = 503 if err and "not configured" in err else 401
        raise HTTPException(status_code=status, detail=err or "Invalid webhook signature")
