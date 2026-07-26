"""
ExtensionsClient — Extension Platform (IDE Extensions & CLI Bridge)

Manages IDE extension sessions, remote browser automation commands, and
the CLI agent bridge for the Cloy Extension Platform. Provides secure
WebSocket-based communication between IDE extensions and the Cloy backend.

Usage:
    from cloy import ExtensionsClient
    ext = ExtensionsClient(bearer_token="eyJ...")
    session = ext.create_session(platform="vscode", platform_version="1.85", ...)
    ext.send_command(session.session_id, "navigate", {"url": "https://example.com"})

Note:
    Base path: /api/v1/integrations/extensions/
    Auth:       Authorization: Bearer <token> or X-Cloy-Api-Key for pipeline keys
    Tier:       PRO required for session creation and agent runs
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

import os
import secrets
import time

import httpx
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .auth import build_auth_headers
from .constants import (
    DEFAULT_BASE_URL,
    DEFAULT_TIMEOUT,
    IDEMPOTENT_METHODS,
    MAX_POLL_SECONDS,
    MAX_RETRIES,
    POLL_INTERVAL,
    RETRY_BASE_DELAY,
    RETRY_STATUSES,
    USER_AGENT,
)
from .exceptions import ExtensionsApiError
from .http_utils import parse_response_json

BASE_PATH = "/api/v1/integrations/extensions"


# =============================================================================
# RESULT DATACLASSES
# =============================================================================

@dataclass
class ExtensionSession:
    """An active extension session with connection details.

    Attributes:
        session_id: Unique session identifier.
        token: Session authentication token.
        token_expires_at: ISO 8601 token expiry timestamp.
        refresh_before_seconds: Seconds before expiry to refresh.
        heartbeat_interval_seconds: Recommended heartbeat interval.
        max_idle_minutes: Maximum idle time before session expires.
        capabilities: Session capability flags.
        ws_endpoint: WebSocket endpoint for real-time communication.
    """
    session_id: str
    token: str
    token_expires_at: str
    refresh_before_seconds: int
    heartbeat_interval_seconds: int
    max_idle_minutes: int
    capabilities: dict[str, bool]
    ws_endpoint: str

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ExtensionSession":
        return cls(
            session_id=d.get("sessionId", ""),
            token=d.get("token", ""),
            token_expires_at=d.get("tokenExpiresAt", ""),
            refresh_before_seconds=d.get("refreshBeforeSeconds", 60),
            heartbeat_interval_seconds=d.get("heartbeatIntervalSeconds", 30),
            max_idle_minutes=d.get("maxIdleMinutes", 60),
            capabilities=d.get("capabilities", {}),
            ws_endpoint=d.get("wsEndpoint", ""),
        )


@dataclass
class AgentRunStatus:
    """Status of an extension-triggered agent run.

    Attributes:
        run_id: Unique run identifier.
        status: Run status (queued, running, completed, failed, cancelled).
        persona: Agent persona used for the run.
        target: Target URL or identifier.
        poll_endpoint: Endpoint to poll for status updates.
        results_endpoint: Endpoint to retrieve results.
        estimated_start_seconds: Estimated time until the run starts.
    """
    run_id: str
    status: str
    persona: str
    target: str
    poll_endpoint: str = ""
    results_endpoint: str = ""
    estimated_start_seconds: Optional[int] = None

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AgentRunStatus":
        return cls(
            run_id=d.get("runId", ""),
            status=d.get("status", ""),
            persona=d.get("persona", ""),
            target=d.get("target", ""),
            poll_endpoint=d.get("pollEndpoint", ""),
            results_endpoint=d.get("resultsEndpoint", ""),
            estimated_start_seconds=d.get("estimatedStartSeconds"),
        )


# =============================================================================
# EXTENSIONS CLIENT
# =============================================================================

class ExtensionsClient:
    """Cloy Extension Platform client.

    Manages IDE extension sessions, remote browser commands, activity
    logging, and the CLI ↔ extension message bridge.

    Usage:
        from cloy import ExtensionsClient
        ext = ExtensionsClient(bearer_token="eyJ...")
        session = ext.create_session(platform="vscode", platform_version="1.85", ...)

    Note:
        All POST requests include an Idempotency-Key header
        to prevent duplicate execution on network retry.
    """

    def __init__(
        self,
        bearer_token: Optional[str] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        on_request: Optional[Callable[[str, str, dict[str, str]], None]] = None,
        on_response: Optional[Callable[[str, str, int, float, str], None]] = None,
    ) -> None:
        """Initialize the ExtensionsClient.

        Args:
            bearer_token: JWT bearer token for authentication. Can also be set
                via the ``CLOY_BEARER_TOKEN`` environment variable.
            api_key: Pipeline API key (``cloy_live_*`` / ``cloy_sk_*``). Can also
                be set via ``CLOY_API_KEY``.
            base_url: Base URL for the Cloy API. Defaults to
                ``https://api.clovinsec.com``. Can also be set via
                ``CLOY_BASE_URL``.
            timeout: HTTP request timeout in seconds (default 30.0).
            on_request: Optional callback ``(method, path, headers)`` called before
                each request.
            on_response: Optional callback ``(method, path, status, duration, request_id)``
                called after each response.

        Raises:
            ValueError: If neither bearer_token nor api_key is provided.
        """
        token = bearer_token or os.environ.get("CLOY_BEARER_TOKEN", "")
        key = api_key or os.environ.get("CLOY_API_KEY", "")
        if not token and not key:
            raise ValueError(
                "bearer_token or api_key is required. "
                "Set CLOY_BEARER_TOKEN / CLOY_API_KEY or pass credentials explicitly."
            )
        self._api_key = key.strip() or None
        self._token = token.strip() or None
        self._base_url = (base_url or os.environ.get("CLOY_BASE_URL", DEFAULT_BASE_URL)).rstrip("/")
        self._timeout = timeout
        self._on_request = on_request
        self._on_response = on_response
        self._last_request_id: str = ""
        self._http = httpx.Client(
            base_url=self._base_url,
            headers={
                **build_auth_headers(api_key=self._api_key, bearer_token=self._token),
                "User-Agent": USER_AGENT,
            },
            timeout=self._timeout,
        )

    @property
    def last_request_id(self) -> str:
        """Request ID of the most recent API call."""
        return self._last_request_id

    def set_token(self, token: str) -> None:
        """Update the bearer token (call after session refresh).

        Args:
            token: New bearer token to use.
        """
        self._token = token.strip()
        self._api_key = None
        for header in ("Authorization", "X-Cloy-Api-Key"):
            self._http.headers.pop(header, None)
        self._http.headers.update(build_auth_headers(bearer_token=self._token))

    def close(self) -> None:
        """Close the underlying httpx client and release resources."""
        self._http.close()

    def __enter__(self) -> "ExtensionsClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    # =========================================================================
    # HTTP HELPER
    # =========================================================================

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        params: Optional[dict[str, str]] = None,
    ) -> dict[str, Any]:
        url = f"{BASE_PATH}{path}"
        req_id = secrets.token_urlsafe(16)
        extra_headers: dict[str, str] = {
            "X-Cloy-Request-Id": req_id,
        }
        self._last_request_id = req_id
        if method in IDEMPOTENT_METHODS:
            extra_headers["Idempotency-Key"] = secrets.token_urlsafe(24)

        if self._on_request:
            self._on_request(method, path, extra_headers)
        start = time.monotonic()

        delay = RETRY_BASE_DELAY
        last_exc: Exception = ExtensionsApiError("No attempts made", 0)
        for attempt in range(MAX_RETRIES + 1):
            try:
                resp = self._http.request(method, url, json=body, params=params, headers=extra_headers)
            except httpx.TimeoutException as e:
                raise ExtensionsApiError(f"Request timed out: {e}", 0) from e
            except httpx.RequestError as e:
                raise ExtensionsApiError(f"Network error: {e}", 0) from e

            if resp.status_code not in RETRY_STATUSES:
                break

            if attempt == MAX_RETRIES:
                last_exc = ExtensionsApiError(f"Server error after {MAX_RETRIES} retries", resp.status_code, {})
                break

            retry_after = resp.headers.get("Retry-After", "")
            try:
                delay = float(retry_after)
            except (ValueError, TypeError):
                delay = min(delay * 2, 60.0)
            time.sleep(delay)
        else:
            if self._on_response:
                self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)
            raise last_exc

        data = parse_response_json(
            resp,
            include_text_detail=True,
            error_factory=ExtensionsApiError,
        )

        if self._on_response:
            self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)

        if not resp.is_success:
            msg = data.get("detail") or data.get("message") or resp.reason_phrase
            raise ExtensionsApiError(str(msg), resp.status_code, data)

        return data

    # =========================================================================
    # SESSIONS
    # =========================================================================

    def create_session(
        self,
        platform: str,
        platform_version: str,
        extension_version: str,
        machine_id: str,
        os_info: Optional[str] = None,
        environment_type: Optional[str] = None,
        capabilities: Optional[list[str]] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> ExtensionSession:
        """Create a new extension session.

        Returns session token and WebSocket endpoint for real-time communication.

        Args:
            platform: IDE platform name (e.g. "vscode", "jetbrains").
            platform_version: IDE platform version.
            extension_version: Extension version string.
            machine_id: Unique machine identifier.
            os_info: Optional operating system info.
            environment_type: Optional environment type (e.g. "development").
            capabilities: Optional list of capability names.
            metadata: Optional session metadata.

        Returns:
            ExtensionSession with token and WebSocket endpoint.
        """
        body: dict[str, Any] = {
            "platform": platform,
            "platformVersion": platform_version,
            "extensionVersion": extension_version,
            "machineId": machine_id,
        }
        if os_info:
            body["osInfo"] = os_info
        if environment_type:
            body["environmentType"] = environment_type
        if capabilities:
            body["capabilities"] = capabilities
        if metadata:
            body["metadata"] = metadata
        resp = self._request("POST", "/sessions", body)
        return ExtensionSession.from_dict(resp.get("data", resp))

    def refresh_session(self, session_id: str, current_token: str) -> dict[str, Any]:
        """Rotate the session token before expiry.

        Args:
            session_id: Session ID to refresh.
            current_token: Current session token.

        Returns:
            dict with new token and expiry details.
        """
        resp = self._request("POST", f"/sessions/{session_id}/refresh", {"currentToken": current_token})
        return resp.get("data", resp)

    def terminate_session(self, session_id: str) -> None:
        """Terminate a session explicitly.

        Args:
            session_id: Session ID to terminate.
        """
        self._request("POST", f"/sessions/{session_id}/end")

    def list_sessions(
        self,
        status: Optional[str] = None,
        platform: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """List active sessions for the tenant.

        Args:
            status: Filter by session status.
            platform: Filter by platform name.

        Returns:
            List of session dicts.
        """
        params: dict[str, str] = {}
        if status:
            params["status"] = status
        if platform:
            params["platform"] = platform
        resp = self._request("GET", "/sessions", params=params)
        return resp.get("data", {}).get("sessions", [])

    # =========================================================================
    # ACTIVITY LOGGING
    # =========================================================================

    def log_activity(self, session_id: str, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Log a batch of activity events (max 100 per call).

        Args:
            session_id: Session ID to log events for.
            events: List of activity event dicts.

        Returns:
            dict with operation result.
        """
        resp = self._request("POST", f"/sessions/{session_id}/activity", {"events": events})
        return resp.get("data", {})

    def query_activity(
        self,
        session_id: Optional[str] = None,
        event_type: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Query the activity log.

        Args:
            session_id: Filter by session ID.
            event_type: Filter by event type.
            limit: Maximum events to return.
            offset: Offset for pagination.

        Returns:
            List of activity event dicts.
        """
        params: dict[str, str] = {"limit": str(limit), "offset": str(offset)}
        if session_id:
            params["sessionId"] = session_id
        if event_type:
            params["type"] = event_type
        resp = self._request("GET", "/activity", params=params)
        return resp.get("data", {}).get("events", [])

    # =========================================================================
    # HEARTBEAT
    # =========================================================================

    def heartbeat(
        self,
        session_id: str,
        timestamp: str,
        memory_usage_mb: Optional[float] = None,
        active_scans: Optional[int] = None,
        findings_in_view: Optional[int] = None,
        idle_seconds: Optional[int] = None,
        network_latency_ms: Optional[float] = None,
    ) -> dict[str, Any]:
        """Send keep-alive heartbeat. Call every heartbeat_interval_seconds.

        Args:
            session_id: Session ID.
            timestamp: ISO 8601 timestamp.
            memory_usage_mb: Optional memory usage in MB.
            active_scans: Optional number of active scans.
            findings_in_view: Optional number of findings in view.
            idle_seconds: Optional idle time in seconds.
            network_latency_ms: Optional network latency in ms.

        Returns:
            dict with operation result.
        """
        body: dict[str, Any] = {"sessionId": session_id, "timestamp": timestamp}
        if memory_usage_mb is not None:
            body["memoryUsageMb"] = memory_usage_mb
        if active_scans is not None:
            body["activeScans"] = active_scans
        if findings_in_view is not None:
            body["findingsInView"] = findings_in_view
        if idle_seconds is not None:
            body["idleSeconds"] = idle_seconds
        if network_latency_ms is not None:
            body["networkLatencyMs"] = network_latency_ms
        resp = self._request("POST", "/heartbeat", body)
        return resp.get("data", {})

    # =========================================================================
    # AGENT RUNS
    # =========================================================================

    def trigger_agent_run(
        self,
        persona: str,
        target: str,
        session_id: str,
        scan_type: str = "quick_scan",
        max_iterations: Optional[int] = None,
        timeout: Optional[int] = None,
        scope: Optional[dict[str, Any]] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> AgentRunStatus:
        """Queue a server-side agent scan from the extension.

        Args:
            persona: Agent persona to use.
            target: URL or target to scan.
            session_id: Active session ID.
            scan_type: Scan type (quick_scan, full_scan, etc.).
            max_iterations: Maximum agent iterations.
            timeout: Timeout in seconds.
            scope: Optional scan scope configuration.
            metadata: Optional run metadata.

        Returns:
            AgentRunStatus with run ID and polling endpoints.
        """
        body: dict[str, Any] = {
            "persona": persona,
            "target": target,
            "scanType": scan_type,
        }
        if max_iterations is not None:
            body["maxIterations"] = max_iterations
        if timeout is not None:
            body["timeout"] = timeout
        if scope:
            body["scope"] = scope
        if metadata:
            body["metadata"] = metadata
        resp = self._request("POST", f"/sessions/{session_id}/agent-run", body)
        return AgentRunStatus.from_dict(resp.get("data", resp))

    def get_agent_run_status(self, session_id: str, run_id: str) -> AgentRunStatus:
        """Poll agent run status.

        Args:
            session_id: Session that triggered the run.
            run_id: Run ID to poll.

        Returns:
            AgentRunStatus with current status.
        """
        resp = self._request("GET", f"/sessions/{session_id}/agent-runs/{run_id}")
        return AgentRunStatus.from_dict(resp.get("data", resp))

    def get_agent_run_results(self, session_id: str, run_id: str) -> dict[str, Any]:
        """Get agent run results with findings.

        Args:
            session_id: Session that triggered the run.
            run_id: Run ID to retrieve results for.

        Returns:
            dict with run results and findings.
        """
        resp = self._request("GET", f"/sessions/{session_id}/agent-runs/{run_id}")
        return resp.get("data", resp)

    def cancel_agent_run(self, run_id: str) -> None:
        """Cancel a running or queued agent run.

        Args:
            run_id: Run ID to cancel.
        """
        self._request("POST", f"/agents/{run_id}/cancel")

    def run_and_wait(
        self,
        persona: str,
        target: str,
        session_id: str,
        scan_type: str = "quick_scan",
        max_iterations: Optional[int] = None,
        timeout: Optional[int] = None,
        on_status: Optional[Callable[[dict[str, Any]], None]] = None,
        poll_interval: float = POLL_INTERVAL,
        max_wait: float = MAX_POLL_SECONDS,
    ) -> dict[str, Any]:
        """Trigger an agent run and poll until completion.

        Args:
            persona: Agent persona to use.
            target: URL or target to scan.
            session_id: Active session ID.
            scan_type: Scan type.
            max_iterations: Maximum agent iterations.
            timeout: Timeout in seconds.
            on_status: Optional callback ``({"runId": ..., "status": ...})``.
            poll_interval: Seconds between status checks.
            max_wait: Maximum seconds to wait.

        Returns:
            dict with run results and findings.

        Raises:
            ExtensionsApiError: If the run fails or times out.
        """
        run = self.trigger_agent_run(
            persona=persona,
            target=target,
            session_id=session_id,
            scan_type=scan_type,
            max_iterations=max_iterations,
            timeout=timeout,
        )

        start_time = time.monotonic()
        while time.monotonic() - start_time < max_wait:
            time.sleep(poll_interval)
            status = self.get_agent_run_status(session_id, run.run_id)
            if on_status:
                on_status({"runId": status.run_id, "status": status.status})

            if status.status == "completed":
                return self.get_agent_run_results(session_id, run.run_id)

            if status.status in ("failed", "cancelled"):
                raise ExtensionsApiError(
                    f"Agent run {run.run_id} ended: {status.status}", 0, status
                )

        raise ExtensionsApiError(f"Agent run {run.run_id} timed out after {max_wait}s", 0)

    # =========================================================================
    # SECURITY AUDIT
    # =========================================================================

    def get_security_audit(
        self,
        session_id: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Query extension security audit log.

        Args:
            session_id: Filter by session ID.
            limit: Maximum events to return.

        Returns:
            List of security audit event dicts.
        """
        params: dict[str, str] = {"limit": str(limit)}
        if session_id:
            params["sessionId"] = session_id
        resp = self._request("GET", "/security/audit", params=params)
        return resp.get("data", {}).get("events", [])

    def report_incident(
        self,
        session_id: str,
        incident_type: str,
        severity: str,
        description: str,
        evidence: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Report a security incident from the extension.

        Args:
            session_id: Session where the incident occurred.
            incident_type: Type of security incident.
            severity: Severity level (low, medium, high, critical).
            description: Detailed incident description.
            evidence: Optional evidence data.

        Returns:
            dict with incident report result.
        """
        body: dict[str, Any] = {
            "incidentType": incident_type,
            "severity": severity,
            "description": description,
        }
        if evidence:
            body["evidence"] = evidence
        resp = self._request("POST", f"/sessions/{session_id}/security-report", body)
        return resp.get("data", resp)

    # =========================================================================
    # SESSION DETAILS
    # =========================================================================

    def get_session(self, session_id: str) -> ExtensionSession:
        """Get details for a specific session.

        Args:
            session_id: Session ID to retrieve.

        Returns:
            ExtensionSession with current session details.
        """
        resp = self._request("GET", f"/sessions/{session_id}")
        return ExtensionSession.from_dict(resp.get("data", resp))

    # =========================================================================
    # REMOTE BROWSER COMMANDS
    # =========================================================================

    def send_command(
        self,
        session_id: str,
        action: str,
        params: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Send a raw browser command to the active extension session.

        The command is routed to the browser extension via the Cloy backend WebSocket.

        Args:
            session_id: Active extension session ID.
            action: Command action name.
            params: Optional command parameters.

        Returns:
            dict with command result or commandId for polling.

        Example:
            client.send_command(session_id, "navigate", {"url": "https://example.com"})
        """
        resp = self._request(
            "POST",
            f"/sessions/{session_id}/command",
            {"action": action, "params": params or {}},
        )
        return resp.get("data", resp)

    def send_command_and_wait(
        self,
        session_id: str,
        action: str,
        params: Optional[dict[str, Any]] = None,
        timeout: float = 30.0,
    ) -> Any:
        """Send a command and poll until the result is ready.

        Args:
            session_id: Active extension session ID.
            action: Command action name.
            params: Optional command parameters.
            timeout: Max seconds to wait for result.

        Returns:
            Command result (type depends on action).

        Raises:
            ExtensionsApiError: If the command fails or times out.
        """
        cmd = self.send_command(session_id, action, params)
        result = cmd.get("result")
        if result is not None:
            return result

        command_id = cmd.get("commandId", "")
        start = time.monotonic()
        while time.monotonic() - start < timeout:
            time.sleep(1.0)
            poll = self._request("GET", f"/sessions/{session_id}/command/{command_id}")
            pd = poll.get("data", poll)
            if pd.get("status") == "completed":
                return pd.get("result")
            if pd.get("status") == "failed":
                raise ExtensionsApiError(f"Command '{action}' failed", 0, pd)

        raise ExtensionsApiError(f"Command '{action}' timed out after {timeout}s", 0)

    def navigate(
        self,
        session_id: str,
        url: str,
        wait_until: str = "load",
        timeout_ms: int = 30000,
    ) -> dict[str, Any]:
        """Navigate the browser to a URL.

        Args:
            session_id: Active extension session ID.
            url: URL to navigate to.
            wait_until: Navigation wait condition (load, domcontentloaded, etc.).
            timeout_ms: Navigation timeout in milliseconds.

        Returns:
            dict with navigation result.
        """
        return self.send_command_and_wait(
            session_id, "navigate", {"url": url, "waitUntil": wait_until, "timeoutMs": timeout_ms}
        )

    def click(
        self,
        session_id: str,
        selector: str,
        button: str = "left",
        double_click: bool = False,
    ) -> dict[str, Any]:
        """Click an element by CSS selector or XPath.

        Args:
            session_id: Active extension session ID.
            selector: CSS selector or XPath of the element to click.
            button: Mouse button (left, right, middle).
            double_click: Whether to double-click.

        Returns:
            dict with click result.
        """
        return self.send_command_and_wait(
            session_id, "click", {"selector": selector, "button": button, "doubleClick": double_click}
        )

    def fill(self, session_id: str, selector: str, value: str) -> dict[str, Any]:
        """Fill an input field.

        Args:
            session_id: Active extension session ID.
            selector: CSS selector or XPath of the input field.
            value: Value to fill.

        Returns:
            dict with fill result.
        """
        return self.send_command_and_wait(session_id, "fill", {"selector": selector, "value": value})

    def select_option(self, session_id: str, selector: str, value: str) -> dict[str, Any]:
        """Select an option from a ``<select>`` element.

        Args:
            session_id: Active extension session ID.
            selector: CSS selector of the select element.
            value: Option value to select.

        Returns:
            dict with selection result.
        """
        return self.send_command_and_wait(session_id, "select", {"selector": selector, "value": value})

    def hover(self, session_id: str, selector: str) -> None:
        """Hover over an element.

        Args:
            session_id: Active extension session ID.
            selector: CSS selector or XPath of the element.
        """
        self.send_command_and_wait(session_id, "hover", {"selector": selector})

    def scroll(
        self,
        session_id: str,
        x: int = 0,
        y: int = 0,
        selector: Optional[str] = None,
    ) -> None:
        """Scroll the page or a specific element.

        Args:
            session_id: Active extension session ID.
            x: Horizontal scroll offset.
            y: Vertical scroll offset.
            selector: Optional element to scroll (scrolls page if None).
        """
        params: dict[str, Any] = {"x": x, "y": y}
        if selector:
            params["selector"] = selector
        self.send_command_and_wait(session_id, "scroll", params)

    def wait_for_element(
        self, session_id: str, selector: str, timeout_ms: int = 10000
    ) -> dict[str, Any]:
        """Wait for an element to appear in the DOM.

        Args:
            session_id: Active extension session ID.
            selector: CSS selector or XPath of the element to wait for.
            timeout_ms: Maximum wait time in milliseconds.

        Returns:
            dict with element details.
        """
        return self.send_command_and_wait(
            session_id, "wait_for_element", {"selector": selector}, timeout=timeout_ms / 1000
        )

    def take_screenshot(
        self,
        session_id: str,
        tab_id: Optional[int] = None,
        full_page: bool = False,
        format: str = "png",
    ) -> dict[str, Any]:
        """Take a screenshot of the current tab.

        Args:
            session_id: Active extension session ID.
            tab_id: Optional tab ID.
            full_page: Whether to capture the full page (scroll).
            format: Image format (png, jpeg).

        Returns:
            dict with keys: dataUrl (base64 PNG/JPEG), width, height, format
        """
        params: dict[str, Any] = {"fullPage": full_page, "format": format}
        if tab_id is not None:
            params["tabId"] = tab_id
        return self.send_command_and_wait(session_id, "screenshot", params)

    def evaluate_js(
        self,
        session_id: str,
        script: str,
        tab_id: Optional[int] = None,
        await_promise: bool = False,
    ) -> dict[str, Any]:
        """Evaluate a JavaScript expression in the page context.

        Args:
            session_id: Active extension session ID.
            script: JavaScript code to evaluate.
            tab_id: Optional tab ID.
            await_promise: Whether to await the promise result.

        Returns:
            dict with keys: result (any), type (str)
        """
        params: dict[str, Any] = {"script": script, "awaitPromise": await_promise}
        if tab_id is not None:
            params["tabId"] = tab_id
        return self.send_command_and_wait(session_id, "evaluate", params)

    def get_dom_snapshot(
        self,
        session_id: str,
        tab_id: Optional[int] = None,
        max_html_bytes: int = 500_000,
    ) -> dict[str, Any]:
        """Get a full DOM snapshot including HTML, forms, links, scripts, security issues.

        Args:
            session_id: Active extension session ID.
            tab_id: Optional tab ID.
            max_html_bytes: Maximum HTML bytes to capture.

        Returns:
            dict with keys: url, title, html, forms, links, scripts,
            securityIssues, capturedAt
        """
        params: dict[str, Any] = {"maxHtmlBytes": max_html_bytes}
        if tab_id is not None:
            params["tabId"] = tab_id
        return self.send_command_and_wait(session_id, "dom_snapshot", params)

    def get_network_log(
        self,
        session_id: str,
        tab_id: Optional[int] = None,
        limit: int = 100,
        resource_type: Optional[str] = None,
    ) -> dict[str, Any]:
        """Get network request log for the active tab.

        Args:
            session_id: Active extension session ID.
            tab_id: Optional tab ID.
            limit: Maximum entries to return.
            resource_type: Filter by resource type.

        Returns:
            dict with network log entries.
        """
        params: dict[str, Any] = {"limit": limit}
        if tab_id is not None:
            params["tabId"] = tab_id
        if resource_type:
            params["resourceType"] = resource_type
        return self.send_command_and_wait(session_id, "get_network_log", params)

    def get_console_log(
        self,
        session_id: str,
        tab_id: Optional[int] = None,
        limit: int = 100,
        level: str = "log",
    ) -> dict[str, Any]:
        """Get console output log for the active tab.

        Args:
            session_id: Active extension session ID.
            tab_id: Optional tab ID.
            limit: Maximum entries to return.
            level: Console log level (log, warn, error, debug).

        Returns:
            dict with console log entries.
        """
        params: dict[str, Any] = {"limit": limit, "level": level}
        if tab_id is not None:
            params["tabId"] = tab_id
        return self.send_command_and_wait(session_id, "get_console_log", params)

    def get_cookies(
        self, session_id: str, url: Optional[str] = None
    ) -> dict[str, Any]:
        """Get cookies for the current session or a specific URL.

        Args:
            session_id: Active extension session ID.
            url: Optional URL to filter cookies by.

        Returns:
            dict with keys: cookies (list), flagIssues (list)
        """
        params: dict[str, Any] = {}
        if url:
            params["url"] = url
        return self.send_command_and_wait(session_id, "get_cookies", params)

    def get_storage(
        self, session_id: str, tab_id: Optional[int] = None
    ) -> dict[str, Any]:
        """Get localStorage and sessionStorage contents.

        Args:
            session_id: Active extension session ID.
            tab_id: Optional tab ID.

        Returns:
            dict with keys: localStorage (dict), sessionStorage (dict)
        """
        params: dict[str, Any] = {}
        if tab_id is not None:
            params["tabId"] = tab_id
        return self.send_command_and_wait(session_id, "get_storage", params)

    # =========================================================================
    # ACTIVITY SUMMARY
    # =========================================================================

    def get_activity_summary(self, session_id: str) -> dict[str, Any]:
        """Get aggregate activity statistics for a session.

        Args:
            session_id: Session ID.

        Returns:
            dict with keys: sessionId, totalEvents, byType, firstEventAt, lastEventAt
        """
        resp = self._request("GET", f"/sessions/{session_id}/activity-summary")
        return resp.get("data", resp)

    # =========================================================================
    # AGENT RUN HISTORY
    # =========================================================================

    def list_agent_runs(
        self,
        status: Optional[str] = None,
        session_id: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """List all agent runs for the tenant with optional filters.

        Args:
            status: Filter by run status.
            session_id: Filter by session ID.
            limit: Maximum runs to return.
            offset: Offset for pagination.

        Returns:
            dict with keys: runs (list[AgentRunStatus-like dicts]), total (int)
        """
        params: dict[str, str] = {"limit": str(limit), "offset": str(offset)}
        if status:
            params["status"] = status
        if session_id:
            params["sessionId"] = session_id
        resp = self._request("GET", "/agents/runs", params=params)
        return resp.get("data", resp)

    # =========================================================================
    # CLI ↔ EXTENSION BRIDGE
    # =========================================================================

    def register_cli_agent(
        self,
        machine_id: str,
        cli_version: str,
        hostname: str = "",
        capabilities: Optional[list[str]] = None,
        active_personas: Optional[list[str]] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Register a CLI agent instance so IDE extensions can discover it.

        Called by the CLI agent on startup and periodically to maintain
        its online presence.

        Args:
            machine_id: Unique machine identifier.
            cli_version: CLI agent version string.
            hostname: Machine hostname.
            capabilities: Optional list of agent capabilities.
            active_personas: Optional list of active agent personas.
            metadata: Optional registration metadata.

        Returns:
            dict with keys: agentId, status
        """
        body: dict[str, Any] = {
            "machineId": machine_id,
            "cliVersion": cli_version,
            "hostname": hostname,
        }
        if capabilities:
            body["capabilities"] = capabilities
        if active_personas:
            body["activePersonas"] = active_personas
        if metadata:
            body["metadata"] = metadata
        resp = self._request("POST", "/cli/register", body)
        return resp.get("data", resp)

    def list_cli_agents(self) -> dict[str, Any]:
        """List all online CLI agents for the tenant (seen in last 5 minutes).

        Returns:
            dict with keys: agents (list), total (int)
        """
        resp = self._request("GET", "/cli/agents")
        return resp.get("data", resp)

    def cli_heartbeat(
        self,
        machine_id: str,
        agent_id: Optional[str] = None,
        active_personas: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Send a CLI agent heartbeat to maintain online status.

        Returns any pending messages queued for this agent.

        Args:
            machine_id: Machine identifier.
            agent_id: Optional agent ID.
            active_personas: Optional list of active personas.

        Returns:
            dict with keys: ack (bool), serverTime, pendingMessages (list)
        """
        body: dict[str, Any] = {"machineId": machine_id}
        if agent_id:
            body["agentId"] = agent_id
        if active_personas:
            body["activePersonas"] = active_personas
        resp = self._request("POST", "/cli/heartbeat", body)
        return resp.get("data", resp)

    def send_cli_message(
        self,
        target_agent_id: str,
        action: str,
        payload: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Send a message/command from the IDE extension to a CLI agent.

        The CLI agent picks it up via heartbeat polling.

        Args:
            target_agent_id: Target CLI agent ID.
            action: Action name for the CLI agent to execute.
            payload: Optional action payload.

        Returns:
            dict with keys: messageId, status
        """
        body: dict[str, Any] = {
            "targetAgentId": target_agent_id,
            "action": action,
            "payload": payload or {},
        }
        resp = self._request("POST", "/cli/message", body)
        return resp.get("data", resp)

    def respond_to_cli_message(
        self,
        message_id: str,
        response: dict[str, Any],
    ) -> dict[str, Any]:
        """CLI agent responds to a bridge message.

        Args:
            message_id: Message ID to respond to.
            response: Response payload.

        Returns:
            dict with keys: messageId, status
        """
        resp = self._request("POST", "/cli/respond", {"messageId": message_id, "response": response})
        return resp.get("data", resp)

    def get_cli_message_status(self, message_id: str) -> dict[str, Any]:
        """Check the status and response of a bridge message.

        Args:
            message_id: Message ID to check.

        Returns:
            dict with message status and response.
        """
        resp = self._request("GET", f"/cli/messages/{message_id}")
        return resp.get("data", resp)

    def send_and_wait_cli_message(
        self,
        target_agent_id: str,
        action: str,
        payload: Optional[dict[str, Any]] = None,
        poll_interval: float = 2.0,
        max_wait: float = 60.0,
    ) -> dict[str, Any]:
        """Send a message to a CLI agent and poll until it responds.

        Returns the full message record including response payload.

        Args:
            target_agent_id: CLI agent ID to send the message to.
            action: Action name for the CLI agent to execute.
            payload: Optional action payload.
            poll_interval: Seconds between status polls.
            max_wait: Maximum seconds to wait for a response.

        Returns:
            dict with message status and response.

        Raises:
            ExtensionsApiError: If the message fails or times out.
        """
        sent = self.send_cli_message(target_agent_id, action, payload)
        message_id = sent.get("messageId", "")
        start = time.monotonic()

        while time.monotonic() - start < max_wait:
            time.sleep(poll_interval)
            msg = self.get_cli_message_status(message_id)
            status = msg.get("status", "")
            if status == "completed":
                return msg
            if status not in ("pending", "delivered"):
                raise ExtensionsApiError(
                    f"CLI message {message_id} has unexpected status: {status}", 0, msg
                )

        raise ExtensionsApiError(f"CLI message {message_id} timed out after {max_wait}s", 0)

    # =========================================================================
    # PLATFORMS
    # =========================================================================

    def list_platforms(self) -> dict[str, Any]:
        """List all supported cloud IDE platforms.

        Returns:
            dict with key: platforms (list)
        """
        resp = self._request("GET", "/platforms")
        return resp.get("data", {})
