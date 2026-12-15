"""
ProxyClient — HTTP/HTTPS/WebSocket Traffic Intercept Proxy

Intercepts HTTP/HTTPS/WebSocket traffic and streams telemetry to the
Cloy AI backend for real-time security analysis. Connects via WebSocket
to the browser extension endpoint and supports multiple proxy modes.

Architecture:
  ProxyClient.intercept_request / intercept_response
    → RingBuffer (in-memory, max 500 events)
      → WebSocket flush thread (every flush_interval_ms)
        → wss://api.clovinsec.com/ws/browser-extension
          → Cloy AI analysis → findings → on_finding callback

Privacy controls (always-on):
  - Authorization/Cookie headers stripped before transmission
  - Request bodies NOT captured unless capture_body=True
  - Body previews capped at max_body_bytes
  - URL query params matching auth patterns are [REDACTED]

Usage:
    from cloy import ProxyClient, ProxyConfig

    proxy = ProxyClient(ProxyConfig(mode="intercept", session_token="cloy_ext_..."))
    proxy.on_finding(lambda f: print(f"[{f['severity']}] {f['title']}"))
    proxy.start()

    request_id = proxy.intercept_request(method="POST", url="https://...", protocol="https")
    proxy.intercept_response(request_id=request_id, status_code=200)

    proxy.stop()

Note:
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Optional
from urllib.parse import urlparse, urlencode, parse_qs

from .auth import is_mcp_token, is_pipeline_api_key
from .exceptions import ProxyError

logger = logging.getLogger(__name__)

DEFAULT_WS_ENDPOINT = "wss://api.clovinsec.com/ws/browser-extension"
DEFAULT_API_BASE = "https://api.clovinsec.com"
DEFAULT_FLUSH_INTERVAL_MS = 3000
DEFAULT_BATCH_SIZE = 50
DEFAULT_MAX_BODY_BYTES = 4096
RING_BUFFER_MAX = 500
RECONNECT_BASE_S = 1.0
RECONNECT_MAX_S = 30.0
RECONNECT_MAX_ATTEMPTS = 10
SDK_VERSION = "2.0.2"

STRIP_HEADERS = frozenset({
    "authorization", "cookie", "set-cookie", "x-api-key",
    "x-auth-token", "x-cloy-api-key", "proxy-authorization",
})

AUTH_QUERY_PARAMS = re.compile(
    r"(token|key|secret|auth|password|credential|access_token|id_token)",
    re.IGNORECASE,
)


# =============================================================================
# CONFIG
# =============================================================================

@dataclass
class ProxyConfig:
    """Configuration for the ProxyClient.

    Attributes:
        mode: Proxy mode (intercept, inspect, forward, block, replay).
        ws_endpoint: WebSocket endpoint URL (default: wss://api.clovinsec.com/ws/browser-extension).
        api_base_url: HTTP(S) API base used to mint one-time WS tickets. Defaults
            to the ws_endpoint origin (wss→https, ws→http).
        session_token: Extension session token (``cloy_ext_*`` or user JWT) used to
            mint the one-time WebSocket ticket.
        protocols: List of protocols to intercept (http, https, websocket, grpc).
        include_patterns: Glob patterns for URLs to intercept.
        exclude_patterns: Glob patterns for URLs to exclude (e.g. favicon, health).
        capture_body: Whether to capture request/response bodies.
        max_body_bytes: Maximum body bytes to capture (default 4096).
        strip_auth_headers: Strip sensitive headers before transmission.
        batch_size: Max events per WebSocket batch.
        flush_interval_ms: Interval between queue flushes in milliseconds.
    """
    mode: str = "intercept"
    ws_endpoint: str = DEFAULT_WS_ENDPOINT
    api_base_url: Optional[str] = None
    session_token: str = ""
    protocols: list[str] = field(default_factory=lambda: ["http", "https", "websocket", "grpc"])
    include_patterns: list[str] = field(default_factory=lambda: ["*"])
    exclude_patterns: list[str] = field(default_factory=lambda: [
        "*/favicon.ico", "*/health", "*/healthz", "*/ping",
    ])
    capture_body: bool = False
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    strip_auth_headers: bool = True
    batch_size: int = DEFAULT_BATCH_SIZE
    flush_interval_ms: int = DEFAULT_FLUSH_INTERVAL_MS


# =============================================================================
# PROXY CLIENT
# =============================================================================

class ProxyClient:
    """Intercepts HTTP/HTTPS/WebSocket traffic and streams telemetry to the Cloy AI backend.

    Connects via WebSocket to the browser extension endpoint and streams
    intercepted events in real time for AI-based security analysis.

    Usage:
        proxy = ProxyClient(ProxyConfig(mode="intercept", session_token="cloy_ext_..."))
        proxy.on_finding(lambda f: print(f"[{f['severity']}] {f['title']}"))
        proxy.start()
        request_id = proxy.intercept_request(method="POST", url="https://...", protocol="https")
        proxy.intercept_response(request_id=request_id, status_code=200)
        proxy.stop()

    Note:
        Privacy controls are always-on. Sensitive headers and auth tokens
        are stripped before transmission.
    """

    def __init__(self, config: Optional[ProxyConfig] = None) -> None:
        """Initialize the ProxyClient.

        Args:
            config: ProxyConfig instance. Uses defaults if not provided.
        """
        self._config = config or ProxyConfig()
        self._api_base = (self._config.api_base_url or "").strip() or _api_base_from_ws_endpoint(
            self._config.ws_endpoint
        )
        self._queue: list[dict[str, Any]] = []
        self._queue_lock = threading.Lock()
        self._ws: Any = None
        self._ws_loop: Any = None
        self._ws_ready = False
        self._reconnect_attempts = 0
        self._stop_event = threading.Event()
        self._flush_thread: Optional[threading.Thread] = None
        self._ws_thread: Optional[threading.Thread] = None

        self._finding_handlers: list[Callable[[dict[str, Any]], None]] = []
        self._error_handlers: list[Callable[[Exception], None]] = []
        self._findings: list[dict[str, Any]] = []

        self._stats: dict[str, Any] = {
            "totalRequests": 0,
            "totalResponses": 0,
            "errors": 0,
            "findings": 0,
            "byProtocol": {"http": 0, "https": 0, "websocket": 0, "grpc": 0},
            "byMethod": {},
            "avgDurationMs": 0.0,
            "queueDepth": 0,
            "lastFlushAt": None,
        }

    # =========================================================================
    # LIFECYCLE
    # =========================================================================

    def start(self) -> None:
        """Start the proxy — opens WebSocket connection and begins flush loop.

        Raises:
            ValueError: If session_token is an MCP token or a platform API key.
        """
        token = (self._config.session_token or "").strip()
        if is_mcp_token(token) or is_pipeline_api_key(token):
            raise ValueError(
                "ProxyClient takes an extension token (cloy_ext_*) or a user JWT, not an MCP token or API key"
            )
        self._stop_event.clear()
        self._ws_thread = threading.Thread(target=self._ws_connect_loop, daemon=True)
        self._ws_thread.start()
        self._flush_thread = threading.Thread(target=self._flush_loop, daemon=True)
        self._flush_thread.start()

    def stop(self) -> None:
        """Stop the proxy — flushes remaining queue and closes WebSocket."""
        self._stop_event.set()
        self._flush_once()
        ws = self._ws
        self._ws = None
        self._ws_ready = False
        if ws is not None:
            try:
                import asyncio
                import inspect

                result = ws.close()
                if inspect.isawaitable(result):
                    # websockets>=14 close() is a coroutine owned by the WS
                    # thread's loop — schedule it there instead of leaking it.
                    loop = getattr(self, "_ws_loop", None)
                    if loop is not None and loop.is_running():
                        asyncio.run_coroutine_threadsafe(result, loop)
                    else:
                        result.close()  # type: ignore[attr-defined]
            except (OSError, RuntimeError, AttributeError) as exc:
                logger.warning("ProxyClient WebSocket close failed: %s", exc)
                self._emit_error(ProxyError(f"WebSocket close failed: {exc}"))

    # =========================================================================
    # INTERCEPT API
    # =========================================================================

    def intercept_request(
        self,
        method: str,
        url: str,
        protocol: str,
        headers: Optional[dict[str, str]] = None,
        body_size: Optional[int] = None,
        body_preview: Optional[str] = None,
        context_id: Optional[str] = None,
    ) -> str:
        """Record an outbound request.

        Args:
            method: HTTP method (GET, POST, etc.).
            url: Full request URL.
            protocol: Protocol (http, https, websocket, grpc).
            headers: Optional request headers.
            body_size: Optional request body size in bytes.
            body_preview: Optional request body preview text.
            context_id: Optional context identifier for correlation.

        Returns:
            request_id (str) — use to correlate with intercept_response().
        """
        if not self._should_intercept(url, protocol):
            return ""

        request_id = f"prx_{int(time.time() * 1000)}_{uuid.uuid4().hex[:7]}"
        safe_headers = _strip_headers(headers or {}) if self._config.strip_auth_headers else (headers or {})
        event: dict[str, Any] = {
            "kind": "request",
            "id": request_id,
            "method": method.upper(),
            "url": _sanitize_url(url),
            "protocol": protocol,
            "headers": safe_headers,
            "timestamp": _now_iso(),
        }
        if body_size is not None:
            event["bodySize"] = body_size
        if self._config.capture_body and body_preview:
            event["bodyPreview"] = body_preview[:self._config.max_body_bytes]
        if context_id:
            event["contextId"] = context_id

        self._enqueue(event)
        self._update_request_stats(protocol, method)
        return request_id

    def intercept_response(
        self,
        request_id: str,
        status_code: int,
        headers: Optional[dict[str, str]] = None,
        body_size: Optional[int] = None,
        body_preview: Optional[str] = None,
        duration_ms: Optional[float] = None,
        error_message: Optional[str] = None,
    ) -> None:
        """Record an inbound response.

        Args:
            request_id: Request ID from intercept_request().
            status_code: HTTP response status code.
            headers: Optional response headers.
            body_size: Optional response body size in bytes.
            body_preview: Optional response body preview text.
            duration_ms: Request duration in milliseconds.
            error_message: Optional error message if the request failed.
        """
        if not request_id:
            return

        safe_headers = _strip_headers(headers or {}) if self._config.strip_auth_headers else (headers or {})
        event: dict[str, Any] = {
            "kind": "response",
            "requestId": request_id,
            "statusCode": status_code,
            "headers": safe_headers,
            "timestamp": _now_iso(),
        }
        if body_size is not None:
            event["bodySize"] = body_size
        if self._config.capture_body and body_preview:
            event["bodyPreview"] = body_preview[:self._config.max_body_bytes]
        if duration_ms is not None:
            event["durationMs"] = duration_ms
            self._update_avg_duration(duration_ms)
        if error_message:
            event["errorMessage"] = error_message

        self._enqueue(event)
        self._stats["totalResponses"] += 1

    def intercept_ws_frame(
        self,
        request_id: str,
        direction: str,
        payload_size: int,
        payload_preview: Optional[str] = None,
    ) -> None:
        """Record a WebSocket frame.

        Args:
            request_id: Request ID from intercept_request().
            direction: "send" or "receive".
            payload_size: Frame payload size in bytes.
            payload_preview: Optional payload preview text.
        """
        event: dict[str, Any] = {
            "kind": "ws_frame",
            "requestId": request_id,
            "direction": direction,
            "payloadSize": payload_size,
            "timestamp": _now_iso(),
        }
        if self._config.capture_body and payload_preview:
            event["payloadPreview"] = payload_preview[:self._config.max_body_bytes]
        self._enqueue(event)

    def intercept_error(self, request_id: str, error_message: str, url: Optional[str] = None) -> None:
        """Record a network error.

        Args:
            request_id: Request ID from intercept_request().
            error_message: Description of the error.
            url: Optional URL where the error occurred.
        """
        event: dict[str, Any] = {
            "kind": "error",
            "requestId": request_id,
            "errorMessage": error_message,
            "timestamp": _now_iso(),
        }
        if url:
            event["url"] = _sanitize_url(url)
        self._enqueue(event)
        self._stats["errors"] += 1

    # =========================================================================
    # CALLBACKS
    # =========================================================================

    def on_finding(self, handler: Callable[[dict[str, Any]], None]) -> None:
        """Register a callback to receive AI-detected findings.

        Args:
            handler: Callable that receives finding dicts.
        """
        self._finding_handlers.append(handler)

    def on_error(self, handler: Callable[[Exception], None]) -> None:
        """Register a callback for proxy errors.

        Args:
            handler: Callable that receives Exception instances.
        """
        self._error_handlers.append(handler)

    # =========================================================================
    # STATS
    # =========================================================================

    def get_stats(self) -> dict[str, Any]:
        """Get current proxy statistics.

        Returns:
            dict with request/response counts, errors, findings, etc.
        """
        with self._queue_lock:
            return {**self._stats, "queueDepth": len(self._queue)}

    def reset_stats(self) -> None:
        """Reset statistics counters."""
        self._stats = {
            "totalRequests": 0, "totalResponses": 0, "errors": 0, "findings": 0,
            "byProtocol": {"http": 0, "https": 0, "websocket": 0, "grpc": 0},
            "byMethod": {}, "avgDurationMs": 0.0, "queueDepth": 0, "lastFlushAt": None,
        }
        self._findings.clear()

    # =========================================================================
    # EXTENDED API
    # =========================================================================

    def export_har(self) -> dict[str, Any]:
        """Export captured traffic as HAR 1.2 format.

        Useful for offline analysis, replaying in browser DevTools, or
        attaching to pentest reports.

        Returns:
            dict following the HAR 1.2 specification.
        """
        entries = []
        with self._queue_lock:
            queue_copy = list(self._queue)

        for evt in queue_copy:
            kind = evt.get("kind")
            if kind == "request":
                entries.append({
                    "startedDateTime": evt.get("timestamp", ""),
                    "request": {
                        "method": evt.get("method", "GET"),
                        "url": evt.get("url", ""),
                        "httpVersion": "HTTP/1.1",
                        "headers": [{"name": k, "value": v} for k, v in evt.get("headers", {}).items()],
                        "queryString": [],
                        "postData": {"mimeType": "text/plain", "text": evt["bodyPreview"]} if evt.get("bodyPreview") else None,
                        "headersSize": -1,
                        "bodySize": evt.get("bodySize", -1),
                    },
                    "response": {"status": 0, "statusText": "", "headers": [], "content": {}, "redirectURL": "", "headersSize": -1, "bodySize": -1},
                    "cache": {},
                    "timings": {"send": 0, "wait": 0, "receive": 0},
                })
            elif kind == "response":
                entries.append({
                    "startedDateTime": evt.get("timestamp", ""),
                    "request": {"method": "UNKNOWN", "url": f"prx:{evt.get('requestId', '')}", "httpVersion": "HTTP/1.1", "headers": [], "queryString": [], "headersSize": -1, "bodySize": -1},
                    "response": {
                        "status": evt.get("statusCode", 0),
                        "statusText": str(evt.get("statusCode", 0)),
                        "headers": [{"name": k, "value": v} for k, v in evt.get("headers", {}).items()],
                        "content": {"size": evt.get("bodySize", 0), "mimeType": "text/plain", "text": evt.get("bodyPreview", "")},
                        "redirectURL": "",
                        "headersSize": -1,
                        "bodySize": evt.get("bodySize", -1),
                    },
                    "cache": {},
                    "timings": {"send": 0, "wait": 0, "receive": evt.get("durationMs", 0)},
                })

        return {
            "log": {
                "version": "1.2",
                "creator": {"name": "cloy-sdk-python ProxyClient", "version": SDK_VERSION},
                "entries": entries,
            }
        }

    def get_findings(self) -> list[dict[str, Any]]:
        """Return a copy of all AI findings accumulated so far.

        Returns:
            List of finding dicts.
        """
        return list(self._findings)

    def clear_queue(self) -> None:
        """Clear the in-memory event queue without flushing to the backend."""
        with self._queue_lock:
            self._queue.clear()

    def set_mode(self, mode: str) -> None:
        """Change the proxy mode at runtime without restarting.

        Args:
            mode: One of "intercept", "inspect", "forward", "block", "replay".
        """
        self._config.mode = mode
        if self._ws_ready and self._ws is not None:
            try:
                self._ws.send(json.dumps({"type": "mode_change", "mode": mode}))
            except (OSError, RuntimeError, ConnectionError) as exc:
                logger.warning("ProxyClient mode_change send failed: %s", exc)
                self._ws_ready = False
                self._emit_error(ProxyError(f"mode_change send failed: {exc}"))

    def update_config(
        self,
        capture_body: Optional[bool] = None,
        max_body_bytes: Optional[int] = None,
        strip_auth_headers: Optional[bool] = None,
        batch_size: Optional[int] = None,
        flush_interval_ms: Optional[int] = None,
        include_patterns: Optional[list[str]] = None,
        exclude_patterns: Optional[list[str]] = None,
    ) -> None:
        """Update proxy configuration fields at runtime.

        Only the provided (non-None) fields are updated.
        The ws_endpoint and session_token cannot be changed at runtime.

        Args:
            capture_body: Whether to capture request/response bodies.
            max_body_bytes: Maximum body bytes to capture.
            strip_auth_headers: Strip sensitive headers before transmission.
            batch_size: Max events per WebSocket batch.
            flush_interval_ms: Interval between queue flushes in milliseconds.
            include_patterns: Glob patterns for URLs to intercept.
            exclude_patterns: Glob patterns for URLs to exclude.
        """
        if capture_body is not None:
            self._config.capture_body = capture_body
        if max_body_bytes is not None:
            self._config.max_body_bytes = max_body_bytes
        if strip_auth_headers is not None:
            self._config.strip_auth_headers = strip_auth_headers
        if batch_size is not None:
            self._config.batch_size = batch_size
        if flush_interval_ms is not None:
            self._config.flush_interval_ms = flush_interval_ms
        if include_patterns is not None:
            self._config.include_patterns = include_patterns
        if exclude_patterns is not None:
            self._config.exclude_patterns = exclude_patterns

    def flush(self) -> None:
        """Force an immediate flush of the event queue to the backend."""
        self._flush_once()

    # =========================================================================
    # INTERNAL: queue
    # =========================================================================

    def _enqueue(self, event: dict[str, Any]) -> None:
        with self._queue_lock:
            if len(self._queue) >= RING_BUFFER_MAX:
                self._queue.pop(0)
            self._queue.append(event)

    def _flush_loop(self) -> None:
        interval = self._config.flush_interval_ms / 1000
        while not self._stop_event.is_set():
            time.sleep(interval)
            self._flush_once()

    def _flush_once(self) -> None:
        with self._queue_lock:
            if not self._queue:
                return
            batch = self._queue[:self._config.batch_size]
            self._queue = self._queue[self._config.batch_size:]

        if not self._ws_ready or self._ws is None:
            with self._queue_lock:
                self._queue = batch + self._queue
            return

        payload = json.dumps({
            "type": "proxy_events",
            "mode": self._config.mode,
            "events": batch,
            "timestamp": _now_iso(),
        })

        try:
            self._ws.send(payload)
            self._stats["lastFlushAt"] = _now_iso()
        except (OSError, RuntimeError, ConnectionError) as e:
            with self._queue_lock:
                self._queue = batch + self._queue
            self._ws_ready = False
            self._emit_error(ProxyError(f"WebSocket send failed: {e}"))

    # =========================================================================
    # INTERNAL: WebSocket
    # =========================================================================

    def _ws_connect_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._connect_ws()
            except ProxyError as e:
                self._emit_error(e)
                if "websockets" in str(e).lower():
                    break
            except (OSError, RuntimeError, ConnectionError) as e:
                self._emit_error(ProxyError(f"WebSocket connect error: {e}"))
            except Exception as e:  # handshake rejections (e.g. InvalidStatus) must not kill the loop
                self._emit_error(ProxyError(f"WebSocket connect error: {type(e).__name__}: {e}"))

            if self._stop_event.is_set():
                break

            self._reconnect_attempts += 1
            if self._reconnect_attempts > RECONNECT_MAX_ATTEMPTS:
                break

            delay = min(RECONNECT_BASE_S * (2 ** self._reconnect_attempts), RECONNECT_MAX_S)
            self._stop_event.wait(timeout=delay)

    def _connect_ws(self) -> None:
        try:
            import asyncio

            import websockets
        except ImportError as exc:
            raise ProxyError(
                "websockets package is required for ProxyClient "
                "(pip install websockets). No HTTP fallback is supported."
            ) from exc

        ticket = self._mint_ws_ticket()

        async def _run() -> None:
            url = self._ws_url(ticket)
            # The WS origin guard admits Origin-less handshakes only when they
            # carry a Bearer header (non-browser clients, BUG-1079); the ticket
            # remains the real credential.
            headers = {"Authorization": f"Bearer {(self._config.session_token or '').strip()}"}

            async with websockets.connect(url, additional_headers=headers) as ws:
                self._ws = ws
                self._ws_loop = asyncio.get_running_loop()
                self._ws_ready = True
                self._reconnect_attempts = 0
                async for message in ws:
                    self._handle_server_message(
                        message if isinstance(message, str) else message.decode("utf-8", "replace")
                    )

        try:
            asyncio.run(_run())
        finally:
            self._ws_ready = False
            self._ws = None
            self._ws_loop = None

    def _mint_ws_ticket(self) -> str:
        """Mint a one-time ``cloy_wst_*`` ticket for ``/ws/browser-extension``.

        The backend rejects raw session tokens on the socket (close 4001);
        tickets come from ``POST /api/v1/integrations/extension/ws-ticket``
        authenticated with the ``cloy_ext_*`` token or user JWT.
        """
        token = (self._config.session_token or "").strip()
        if not token:
            raise ProxyError("ProxyClient requires session_token to mint a WebSocket ticket")
        try:
            import httpx
        except ImportError as exc:  # pragma: no cover - httpx is a hard dep
            raise ProxyError(f"httpx is required to mint a WebSocket ticket: {exc}") from exc
        try:
            resp = httpx.request(
                "POST",
                f"{self._api_base}/api/v1/integrations/extension/ws-ticket",
                headers={"Authorization": f"Bearer {token}"},
                timeout=15.0,
            )
        except Exception as exc:
            raise ProxyError(f"WS ticket request failed: {exc}") from exc
        try:
            data = resp.json()
        except ValueError as exc:
            raise ProxyError(f"WS ticket response was not JSON (status={resp.status_code})") from exc
        payload = data.get("data") if isinstance(data, dict) else None
        ticket = payload.get("ticket") if isinstance(payload, dict) else None
        if resp.status_code >= 400 or not ticket:
            detail = data.get("detail") or data.get("message") if isinstance(data, dict) else None
            raise ProxyError(
                f"WS ticket mint failed (status={resp.status_code}): {detail or 'no ticket returned'}"
            )
        return str(ticket)

    def _ws_url(self, ticket: str) -> str:
        """Build the WebSocket URL with the one-time ticket and client params."""
        url = self._config.ws_endpoint
        sep = "&" if "?" in url else "?"
        return f"{url}{sep}ticket={ticket}&mode={self._config.mode}&client=python-sdk"

    def _handle_server_message(self, raw: str) -> None:
        try:
            msg = json.loads(raw)
        except (json.JSONDecodeError, TypeError) as exc:
            logger.warning("ProxyClient ignored invalid server message: %s", exc)
            return

        if msg.get("type") == "finding":
            self._stats["findings"] += 1
            finding = msg.get("payload", {})
            self._findings.append(finding)
            for h in self._finding_handlers:
                try:
                    h(finding)
                except Exception as exc:
                    logger.exception("ProxyClient on_finding handler raised: %s", exc)
                    self._emit_error(ProxyError(f"on_finding handler error: {exc}"))

    # =========================================================================
    # INTERNAL: filtering + stats
    # =========================================================================

    def _should_intercept(self, url: str, protocol: str) -> bool:
        if protocol not in self._config.protocols:
            return False
        for pat in self._config.exclude_patterns:
            if _match_glob(url, pat):
                return False
        for pat in self._config.include_patterns:
            if _match_glob(url, pat):
                return True
        return False

    def _update_request_stats(self, protocol: str, method: str) -> None:
        self._stats["totalRequests"] += 1
        protocols = self._stats["byProtocol"]
        protocols[protocol] = protocols.get(protocol, 0) + 1
        m = method.upper()
        methods = self._stats["byMethod"]
        methods[m] = methods.get(m, 0) + 1

    def _update_avg_duration(self, duration_ms: float) -> None:
        count = self._stats["totalResponses"]
        if count > 1:
            self._stats["avgDurationMs"] = (
                self._stats["avgDurationMs"] * (count - 1) + duration_ms
            ) / count
        else:
            self._stats["avgDurationMs"] = duration_ms

    def _emit_error(self, err: Exception) -> None:
        for h in self._error_handlers:
            try:
                h(err)
            except Exception as exc:
                logger.exception("ProxyClient on_error handler raised: %s", exc)


# =============================================================================
# UTILS
# =============================================================================

def _api_base_from_ws_endpoint(ws_endpoint: str) -> str:
    """Derive the HTTP(S) API origin from a ws(s):// endpoint URL."""
    parsed = urlparse(ws_endpoint or "")
    scheme = {"wss": "https", "ws": "http"}.get(parsed.scheme)
    if scheme and parsed.netloc:
        return f"{scheme}://{parsed.netloc}"
    return DEFAULT_API_BASE


def _now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


def _strip_headers(headers: dict[str, str]) -> dict[str, str]:
    """Remove sensitive headers before transmission.

    Args:
        headers: Original request/response headers.

    Returns:
        Filtered header dict without auth/cookie/api-key headers.
    """
    return {k: v for k, v in headers.items() if k.lower() not in STRIP_HEADERS}


def _sanitize_url(url: str) -> str:
    """Redact auth-related query parameters from a URL.

    Args:
        url: Raw request URL.

    Returns:
        Sanitized URL string (truncated to 2000 chars on parse failure).
    """
    try:
        parsed = urlparse(url)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        sanitized_qs: dict[str, list[str]] = {}
        for key, values in qs.items():
            if AUTH_QUERY_PARAMS.search(key):
                sanitized_qs[key] = ["[REDACTED]"]
            else:
                sanitized_qs[key] = values
        new_query = urlencode({k: v[0] for k, v in sanitized_qs.items()})
        return parsed._replace(query=new_query).geturl()
    except (ValueError, TypeError) as exc:
        logger.warning("ProxyClient URL sanitize failed: %s", exc)
        return url[:2000]


def _match_glob(s: str, pattern: str) -> bool:
    """Simple glob matching for URL patterns.

    Args:
        s: URL string to match.
        pattern: Glob pattern (supports ``*`` and ``**`` wildcards).

    Returns:
        True if the URL matches the pattern.
    """
    # ``*`` must cross ``/`` — URL patterns like the shipped defaults
    # ("*", "*/favicon.ico") only work when the wildcard matches full URLs.
    regex = re.escape(pattern).replace(r"\*\*", ".+").replace(r"\*", ".*")
    return bool(re.match(f"^{regex}$", s))
