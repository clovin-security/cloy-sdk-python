"""
Cloy Pipeline API Client — Sync and Async Variants

Provides the primary ``CloyClient`` (sync) and ``AsyncCloyClient`` (async)
for interacting with the Cloy Pipeline API. Supports agent security scans,
ingesting security tool output, CI/CD webhooks, and run management.

Usage:
    from cloy import CloyClient
    client = CloyClient(api_key="cloy_live_...")
    result = client.run_and_wait(persona="pentester", target="https://example.com")

Note:
    Base path: /api/v1/pipeline/
    Auth:       X-Cloy-Api-Key header
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

import contextvars
import json
import logging
import os
import re
import secrets
import time

import httpx
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Literal, Optional, cast
from urllib.parse import quote

from .auth import KeyProviderAuth, build_auth_headers, validate_api_key
from .exceptions import CloyNotSupportedError
from .constants import (
    DEFAULT_BASE_URL,
    DEFAULT_TIMEOUT,
    IDEMPOTENT_METHODS,
    MAX_POLL_SECONDS,
    MAX_RETRIES,
    POLL_INTERVAL,
    POLL_INTERVAL_MAX,
    POLL_INTERVAL_MIN,
    SDK_HEADERS,
)
from .exceptions import CloyApiError, CloyAuthError
from .http_utils import (
    SdkWarningHandler,
    emit_sdk_signals,
    parse_response_json,
    retry_delay,
    should_retry,
)
from .middleware import validate_target
from .pipeline_helpers import normalize_ingest_body, normalize_pipeline_kwargs, normalize_pipeline_run_body

logger = logging.getLogger(__name__)

_REQUEST_TIMEOUT: contextvars.ContextVar[Optional[float]] = contextvars.ContextVar(
    "cloy_request_timeout", default=None
)


@contextmanager
def request_timeout(seconds: float) -> Iterator[None]:
    """Override the HTTP timeout for every call made inside the ``with`` block.

    Works for ``CloyClient`` and ``AsyncCloyClient`` (context-local, so
    concurrent tasks do not affect each other).
    """
    token = _REQUEST_TIMEOUT.set(seconds)
    try:
        yield
    finally:
        _REQUEST_TIMEOUT.reset(token)


_TERMINAL_RUN_STATUS_RE = re.compile(r"ended with status:", re.IGNORECASE)

SdkEventType = Literal["request", "response", "error", "retry", "rate_limited"]
SdkEventHandler = Callable[[dict[str, Any]], None]


def _normalize_start_run_response(resp: dict[str, Any]) -> dict[str, Any]:
    """Ensure sessionId is present for cross-client session linking."""
    data = resp.get("data", resp)
    if isinstance(data, dict):
        run_id = data.get("runId") or data.get("run_id") or ""
        session = (
            data.get("sessionId")
            or data.get("session_id")
            or data.get("unifiedSessionId")
            or data.get("unified_session_id")
            or run_id
        )
        data["sessionId"] = session
        if "data" in resp:
            resp["data"] = data
    return resp

# =============================================================================
# RESULT DATACLASSES
# =============================================================================

@dataclass
class Finding:
    """A single security finding from a pipeline run.

    Attributes:
        id: Unique finding identifier.
        title: Short finding title.
        severity: Severity level (info, low, medium, high, critical).
        type: Finding type/category.
        description: Detailed description of the vulnerability.
        remediation: Remediation steps or guidance.
        url: Affected URL or endpoint.
        evidence: Optional evidence data (base64-encoded or text).
        cve: List of associated CVE identifiers.
        cvss: Optional CVSS score.
        metadata: Additional finding metadata.
    """
    id: str
    title: str
    severity: str
    type: str
    description: str
    remediation: str
    url: Optional[str] = None
    evidence: Optional[str] = None
    cve: Optional[list[str]] = field(default_factory=list)
    cvss: Optional[float] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Finding":
        return cls(
            id=d.get("id", ""),
            title=d.get("title", ""),
            severity=d.get("severity", "info"),
            type=d.get("type", ""),
            description=d.get("description", ""),
            remediation=d.get("remediation", ""),
            url=d.get("url"),
            evidence=d.get("evidence"),
            cve=d.get("cve", []),
            cvss=d.get("cvss"),
            metadata=d.get("metadata", {}),
        )


@dataclass
class RunStatus:
    """Current status of a pipeline run.

    Attributes:
        run_id: Unique run identifier.
        status: Run status (pending, running, completed, failed, cancelled, timeout).
        progress: Progress percentage (0-100).
        current_phase: Current phase description.
        findings_count: Number of findings detected so far.
        started_at: ISO 8601 timestamp of when the run started.
        estimated_completion: ISO 8601 estimated completion time.
        metadata: Additional status metadata.
    """
    run_id: str
    status: str
    progress: int
    current_phase: str
    findings_count: int
    started_at: Optional[str] = None
    estimated_completion: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RunStatus":
        return cls(
            run_id=d.get("runId", d.get("run_id", "")),
            status=d.get("status", ""),
            progress=d.get("progress", 0),
            current_phase=d.get("currentPhase", d.get("current_phase", "")),
            findings_count=d.get("findingsCount", d.get("findings_count", 0)),
            started_at=d.get("startedAt"),
            estimated_completion=d.get("estimatedCompletion"),
            metadata=d.get("metadata", {}),
        )


@dataclass
class RunResult:
    """Complete results of a completed pipeline run.

    Attributes:
        run_id: Unique run identifier.
        status: Final run status.
        findings: List of Finding objects.
        summary: Summary dict (total, by severity, etc.).
        duration: Run duration in seconds.
        completed_at: ISO 8601 completion timestamp.
    """
    run_id: str
    status: str
    findings: list[Finding]
    summary: dict[str, Any]
    duration: int
    completed_at: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RunResult":
        raw_findings = d.get("findings", [])
        return cls(
            run_id=d.get("runId", d.get("run_id", "")),
            status=d.get("status", ""),
            findings=[Finding.from_dict(f) for f in raw_findings],
            summary=d.get("summary", {}),
            duration=d.get("duration", 0),
            completed_at=d.get("completedAt"),
        )


@dataclass
class IngestResult:
    """Result of a security tool output ingestion.

    Attributes:
        ingest_id: Unique ingestion job identifier.
        findings_ingested: Number of findings processed.
        true_positives: Number of true positive findings.
        false_positives: Number of false positive findings.
        status: Ingestion status.
    """
    ingest_id: str
    findings_ingested: int
    true_positives: int
    false_positives: int
    status: str

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "IngestResult":
        return cls(
            ingest_id=d.get("ingestId", ""),
            findings_ingested=d.get("findingsIngested", d.get("rawFindingsCount", 0)),
            true_positives=d.get("truePositives", 0),
            false_positives=d.get("falsePositives", 0),
            status=d.get("status", ""),
        )


@dataclass
class WebhookResult:
    """Result of a webhook registration.

    Attributes:
        webhook_id: Unique webhook identifier.
        endpoint_url: The URL registered as the webhook endpoint.
        secret: HMAC signing secret for payload verification.
        enabled: Whether the webhook is active.
        trigger_type: Event type that triggers the webhook.
    """
    webhook_id: str
    endpoint_url: str
    secret: str
    enabled: bool
    trigger_type: str
    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "WebhookResult":
        return cls(
            webhook_id=d.get("webhookId", ""),
            endpoint_url=d.get("endpointUrl", ""),
            secret=d.get("secret", ""),
            enabled=d.get("enabled", True),
            trigger_type=d.get("triggerType", ""),
            raw=dict(d),
        )

    # list_webhooks used to return raw dicts keyed by the API's camelCase names; keep that access working.
    def __getitem__(self, key: str) -> Any:
        return self.raw[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.raw.get(key, default)


# =============================================================================
# SYNC CLIENT
# =============================================================================

class CloyClient:
    """
    Synchronous Cloy Pipeline API client.

    Usage:
        from cloy import CloyClient
        client = CloyClient(api_key="cloy_live_...")
        result = client.run_and_wait(persona="pentester", target="https://example.com")

    Note:
        All POST requests include an Idempotency-Key header
        to prevent duplicate execution on network retry.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        bearer_token: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        poll_interval: float = POLL_INTERVAL,
        max_wait: float = MAX_POLL_SECONDS,
        on_request: Optional[Callable[[str, str, dict[str, str]], None]] = None,
        on_response: Optional[Callable[[str, str, int, float, str], None]] = None,
        cache_results: bool = False,
        cache_ttl_secs: float = 30.0,
        api_key_provider: Optional[Callable[[], str]] = None,
        on_warning: Optional[SdkWarningHandler] = None,
    ) -> None:
        resolved_key = api_key or os.environ.get("CLOY_API_KEY", "")
        resolved_bearer = bearer_token or os.environ.get("CLOY_BEARER_TOKEN", "")
        if api_key_provider is None and not resolved_key and not resolved_bearer:
            raise CloyAuthError(
                "Cloy API key or bearer token is required. "
                "Set CLOY_API_KEY / CLOY_BEARER_TOKEN or pass api_key=/bearer_token=/api_key_provider="
            )
        if resolved_key:
            resolved_key = validate_api_key(resolved_key)
        self._api_key = resolved_key
        self._bearer_token = resolved_bearer
        self._on_warning = on_warning
        env_base = os.environ.get("CLOY_BASE_URL") or os.environ.get("CLOY_API_URL")
        self._base_url = (base_url or env_base or DEFAULT_BASE_URL).rstrip("/")
        self._timeout = timeout
        self._poll_interval = poll_interval
        self._max_wait = max_wait
        self._on_request = on_request
        self._on_response = on_response
        self._cache_results = cache_results
        self._cache_ttl_secs = cache_ttl_secs
        self._last_request_id: str = ""
        self._cache: dict[str, tuple[RunResult, float]] = {}
        self._event_handlers: dict[str, list[SdkEventHandler]] = {}
        auth_headers: dict[str, str] = (
            {}
            if api_key_provider is not None
            else build_auth_headers(api_key=self._api_key, bearer_token=self._bearer_token)
        )
        self._http = httpx.Client(
            base_url=self._base_url,
            headers={
                **auth_headers,
                **SDK_HEADERS,
            },
            auth=KeyProviderAuth(api_key_provider) if api_key_provider is not None else None,
            timeout=self._timeout,
        )

    def __repr__(self) -> str:
        return f"CloyClient(base_url={self._base_url!r})"

    def close(self) -> None:
        """Close the underlying httpx client and release resources."""
        self._http.close()

    def __enter__(self) -> "CloyClient":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    # =========================================================================
    # EVENT SYSTEM
    # =========================================================================

    def on(self, event: SdkEventType, handler: SdkEventHandler) -> None:
        """Register an SDK event handler.

        Args:
            event: Event type to listen for (request, response, error, retry, rate_limited).
            handler: Callable receiving ``{"type": event, "data": ...}``.
        """
        self._event_handlers.setdefault(event, []).append(handler)

    def off(self, event: SdkEventType, handler: SdkEventHandler) -> None:
        """Unregister a previously registered event handler.

        Args:
            event: Event type the handler was registered for.
            handler: The handler to remove.
        """
        self._event_handlers.get(event, []).remove(handler)

    def _emit(self, event: SdkEventType, data: dict[str, Any]) -> None:
        """Dispatch an SDK event to registered handlers.

        Args:
            event: Event type (``client.py`` ``on`` / ``off`` / ``_request``).
            data: Event payload dict.
        """
        payload: dict[str, Any] = {"type": event, "data": data}
        for handler in self._event_handlers.get(event, []):
            try:
                handler(payload)
            except Exception as exc:
                logger.error(
                    "[cloy-sdk] SdkEventHandler for %r raised: %s",
                    event,
                    exc,
                    exc_info=True,
                )

    # =========================================================================
    # HTTP HELPER
    # =========================================================================

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        params: Optional[dict[str, str]] = None,
        idempotency_key: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        url = f"/api/v1/pipeline{path}"
        req_id = secrets.token_urlsafe(16)
        extra_headers: dict[str, str] = {
            **SDK_HEADERS,
            "X-Cloy-Request-Id": req_id,
        }
        req_timeout = timeout if timeout is not None else _REQUEST_TIMEOUT.get()
        send_opts: dict[str, Any] = {} if req_timeout is None else {"timeout": req_timeout}
        self._last_request_id = req_id
        if method in IDEMPOTENT_METHODS:
            # Caller-supplied key takes precedence; otherwise auto-generate one.
            extra_headers["Idempotency-Key"] = idempotency_key or secrets.token_urlsafe(24)

        request_data: dict[str, Any] = {
            "method": method, "path": path, "headers": extra_headers,
            "body": body, "params": params,
        }
        self._emit("request", request_data)
        if self._on_request:
            self._on_request(method, path, extra_headers)
        start = time.monotonic()

        last_exc: Exception = CloyApiError("No attempts made", 0)
        for attempt in range(MAX_RETRIES + 1):
            try:
                resp = self._http.request(method, url, json=body, params=params, headers=extra_headers, **send_opts)
            except httpx.TimeoutException as e:
                self._emit("error", {"method": method, "path": path, "error": str(e), "type": "timeout"})
                raise CloyApiError(f"Request timed out: {e}", 0) from e
            except httpx.RequestError as e:
                self._emit("error", {"method": method, "path": path, "error": str(e), "type": "network"})
                raise CloyApiError(f"Network error: {e}", 0) from e

            if resp.status_code == 429:
                self._emit("rate_limited", {"method": method, "path": path, "status": resp.status_code})

            emit_sdk_signals(resp, self._on_warning)
            if not should_retry(method, resp.status_code, explicit_idempotency_key=idempotency_key is not None):
                break  # success, non-retryable error, or non-idempotent call

            if attempt == MAX_RETRIES:
                last_exc = CloyApiError(f"Server error after {MAX_RETRIES} retries", resp.status_code, {})

                self._emit("error", {"method": method, "path": path, "status": resp.status_code, "attempts": attempt + 1})
                break

            delay = retry_delay(attempt, resp)
            self._emit("retry", {"method": method, "path": path, "status": resp.status_code, "attempt": attempt + 1, "delay": delay})
            time.sleep(delay)
        else:
            if self._on_response:
                self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)
            raise last_exc

        data = parse_response_json(
            resp,
            include_text_detail=True,
            error_factory=CloyApiError,
        )

        if self._on_response:
            self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)

        self._emit("response", {"method": method, "path": path, "status": resp.status_code, "duration": time.monotonic() - start})

        if not resp.is_success:
            msg = (
                data.get("detail")
                or data.get("message")
                or data.get("error")
                or resp.reason_phrase
            )
            err = CloyApiError.from_response(str(msg), resp.status_code, data)
            self._emit("error", {"method": method, "path": path, "status": resp.status_code, "error": str(err)})
            raise err

        return data

    @property
    def last_request_id(self) -> str:
        """Request ID of the most recent API call."""
        return self._last_request_id

    # =========================================================================
    # PIPELINE RUNS
    # =========================================================================

    def start_run(
        self,
        persona: str,
        target: str,
        scan_type: str = "quick_scan",
        run_type: Optional[str] = None,
        pipeline_run_type: Optional[str] = None,
        max_iterations: Optional[int] = None,
        timeout: Optional[int] = None,
        vulnerability_types: Optional[list[str]] = None,
        custom_instructions: Optional[str] = None,
        callback_url: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
        config: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Start a new agent security scan."""
        if not validate_target(target):
            raise ValueError(f"Invalid or unsafe target: {target}")
        body = normalize_pipeline_run_body(
            persona=persona,
            target=target,
            scan_type=scan_type,
            run_type=run_type,
            pipeline_run_type=pipeline_run_type,
            max_iterations=max_iterations,
            timeout=timeout,
            vulnerability_types=vulnerability_types,
            custom_instructions=custom_instructions,
            callback_url=callback_url,
            metadata=metadata,
            config=config,
        )
        return _normalize_start_run_response(self._request("POST", "/runs", body))

    def get_run_status(self, run_id: str) -> RunStatus:
        """Get current status of a pipeline run."""
        resp = self._request("GET", f"/runs/{run_id}")
        return RunStatus.from_dict(resp.get("data", resp))

    def get_run_results(self, run_id: str) -> RunResult:
        """Get full results of a completed pipeline run."""
        if self._cache_results:
            cached = self._cache.get(run_id)
            if cached and cached[1] > time.monotonic():
                return cached[0]
        resp = self._request("GET", f"/runs/{run_id}/results")
        result = RunResult.from_dict(resp.get("data", resp))
        if self._cache_results:
            self._cache[run_id] = (result, time.monotonic() + self._cache_ttl_secs)
        return result

    def cancel_run(self, run_id: str) -> None:
        """Cancel a running or pending pipeline run."""
        self._request("POST", f"/runs/{run_id}/cancel")

    def update_run_status(
        self,
        run_id: str,
        status: str,
        source: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> None:
        """Record the remediation status an incident tool reports for a run.

        Statuses: open, in_remediation, on_hold, findings_resolved, resolved, closed. The run lifecycle
        (pending, running, completed) is not changed; setting the status a run already has is a no-op.
        Needs the ``pipeline:execute`` scope.
        """
        body: dict[str, Any] = {"status": status}
        if source:
            body["source"] = source
        if metadata:
            body["metadata"] = metadata
        self._request("PATCH", f"/runs/{quote(run_id, safe='')}/remediation-status", body)

    def update_finding_status(
        self,
        finding_id: str,
        status: str,
        source: Optional[str] = None,
        run_id: Optional[str] = None,
        issue_key: Optional[str] = None,
        note: Optional[str] = None,
    ) -> None:
        """Set the status of a finding: open, acknowledged, in_progress, resolved, accepted_risk, false_positive.

        A move the lifecycle does not allow (acknowledged after resolved) raises CloyApiError with status 409;
        setting the status a finding already has is a no-op. Needs the ``pipeline:execute`` scope.
        """
        body: dict[str, Any] = {"status": status}
        for key, value in (("source", source), ("runId", run_id), ("issueKey", issue_key), ("note", note)):
            if value:
                body[key] = value
        self._request("PATCH", f"/findings/{quote(finding_id, safe='')}/status", body)

    def wait_run_via_events(
        self,
        run_id: str,
        on_progress: Optional[Callable[[RunStatus], None]] = None,
        max_wait: float = MAX_POLL_SECONDS,
    ) -> RunResult:
        """Prefer SSE ``/runs/{id}/events``; raises CloyApiError on connect failure."""
        path = f"/api/v1/pipeline/runs/{run_id}/events"
        start = time.monotonic()
        buffer = ""
        with self._http.stream(
            "GET",
            path,
            headers={"Accept": "text/event-stream"},
            timeout=max_wait,
        ) as resp:
            if resp.status_code >= 400:
                raise CloyApiError(f"SSE connect failed: {resp.status_code}", resp.status_code, {})
            for chunk in resp.iter_text():
                if time.monotonic() - start > max_wait:
                    raise CloyApiError(f"Run {run_id} timed out after {max_wait}s", 0)
                buffer += chunk
                while "\n\n" in buffer:
                    part, buffer = buffer.split("\n\n", 1)
                    line = next((ln for ln in part.split("\n") if ln.startswith("data: ")), None)
                    if not line:
                        continue
                    payload = json.loads(line[6:])
                    status_str = str(payload.get("status", "")).lower()
                    if on_progress and payload.get("status"):
                        on_progress(RunStatus.from_dict({
                            "runId": run_id,
                            "status": payload.get("status"),
                            "progress": payload.get("progress", 0),
                            "findingsCount": payload.get("findingsCount", 0),
                            "currentPhase": payload.get("currentPhase"),
                        }))
                    if status_str == "completed":
                        return self.get_run_results(run_id)
                    if status_str in ("failed", "cancelled", "timeout"):
                        raise CloyApiError(
                            f"Pipeline run {run_id} ended with status: {status_str}",
                            0,
                            payload,
                        )
        raise CloyApiError(f"SSE stream closed before run {run_id} completed", 0)

    def run_and_wait(
        self,
        persona: str,
        target: str,
        scan_type: str = "quick_scan",
        run_type: Optional[str] = None,
        pipeline_run_type: Optional[str] = None,
        max_iterations: Optional[int] = None,
        timeout: Optional[int] = None,
        vulnerability_types: Optional[list[str]] = None,
        custom_instructions: Optional[str] = None,
        callback_url: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
        on_progress: Optional[Callable[[RunStatus], None]] = None,
        poll_interval: Optional[float] = None,
        max_wait: Optional[float] = None,
    ) -> RunResult:
        """
        Start a scan and poll until completion. Blocks the calling thread.

        Args:
            on_progress: Optional callback called on each status update.
            poll_interval: Seconds between status checks (default 5).
            max_wait: Maximum seconds to wait (default 1800 = 30 min).

        Returns:
            RunResult with findings, summary, and duration.

        Raises:
            CloyApiError if the scan fails or times out.
        """
        start_resp = self.start_run(
            persona=persona,
            target=target,
            scan_type=scan_type,
            run_type=run_type,
            pipeline_run_type=pipeline_run_type,
            max_iterations=max_iterations,
            timeout=timeout,
            vulnerability_types=vulnerability_types,
            custom_instructions=custom_instructions,
            callback_url=callback_url,
            metadata=metadata,
        )
        run_id: str = start_resp.get("data", {}).get("runId", start_resp.get("runId", ""))
        if not run_id:
            raise CloyApiError("Failed to get runId from start_run response", 0, start_resp)

        effective_poll = poll_interval if poll_interval is not None else self._poll_interval
        effective_max = max_wait if max_wait is not None else self._max_wait

        try:
            return self.wait_run_via_events(run_id, on_progress=on_progress, max_wait=effective_max)
        except CloyApiError as err:
            if _TERMINAL_RUN_STATUS_RE.search(err.message):
                raise
            reason = err.message
            self._emit(
                "retry",
                {
                    "method": "GET",
                    "path": f"/runs/{run_id}/events",
                    "reason": "sse_unavailable",
                    "error": reason,
                },
            )
            logger.warning(
                "[cloy-sdk] SSE wait failed for run %s; continuing via polling: %s",
                run_id,
                reason,
            )

        start_time = time.monotonic()
        poll_interval_current = max(effective_poll, POLL_INTERVAL_MIN)
        while time.monotonic() - start_time < effective_max:
            time.sleep(poll_interval_current)
            status = self.get_run_status(run_id)
            if on_progress:
                on_progress(status)

            if status.status == "completed":
                return self.get_run_results(run_id)

            if status.status in ("failed", "cancelled", "timeout"):
                raise CloyApiError(
                    f"Pipeline run {run_id} ended with status: {status.status}",
                    0,
                    status,
                )

            if status.status in ("running", "pending"):
                poll_interval_current = min(poll_interval_current + 0.5, POLL_INTERVAL_MAX)
            else:
                poll_interval_current = max(effective_poll, POLL_INTERVAL_MIN)

        raise CloyApiError(
            f"Pipeline run {run_id} timed out after {effective_max}s (client-side)",
            0,
        )

    # =========================================================================
    # INGESTION
    # =========================================================================

    def ingest(
        self,
        tool: str,
        data: str | dict[str, Any],
        target: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
        *,
        tool_name: Optional[str] = None,
        analysis_persona: Optional[str] = None,
        callback_url: Optional[str] = None,
    ) -> IngestResult:
        """Ingest security tool output for AI analysis (``tool`` is the format: nessus, sarif, burp, trivy, zap, semgrep, ...)."""
        body = normalize_ingest_body(
            tool, data, target, metadata,
            tool_name=tool_name, analysis_persona=analysis_persona, callback_url=callback_url,
        )
        resp = self._request("POST", "/ingest", body)
        return IngestResult.from_dict(resp.get("data", resp))

    def get_ingest_results(self, ingest_id: str) -> dict[str, Any]:
        """Get AI-enriched analysis results for an ingestion job."""
        return self._request("GET", f"/ingest/{ingest_id}/results")

    # =========================================================================
    # WEBHOOKS
    # =========================================================================

    def create_webhook(
        self,
        name: str,
        trigger_type: str,
        persona: str,
        target: Optional[str] = None,
        enabled: bool = True,
        config: Optional[dict[str, Any]] = None,
        source_filter: Optional[str] = None,
        url: Optional[str] = None,
        target_template: Optional[str] = None,
    ) -> WebhookResult:
        """Register a webhook for CI/CD integration (POST /pipeline/webhooks: name, triggerType, persona, target).

        ``target_template`` is the former keyword for ``target``; ``url`` is accepted and ignored (the API issues the trigger URL).
        """
        resolved_target = target or target_template
        if not resolved_target:
            raise ValueError("create_webhook requires target (the default target for triggered runs)")
        body: dict[str, Any] = {
            "name": name,
            "triggerType": trigger_type,
            "persona": persona,
            "target": resolved_target,
            "enabled": enabled,
        }
        if config:
            body["config"] = config
        if source_filter:
            body["sourceFilter"] = source_filter
        resp = self._request("POST", "/webhooks", body)
        return WebhookResult.from_dict(resp.get("data", resp))

    def list_webhooks(self) -> list[WebhookResult]:
        """List all registered webhooks for the tenant (same type as create_webhook; the secret is only returned at creation)."""
        resp = self._request("GET", "/webhooks")
        return [WebhookResult.from_dict(row) for row in resp.get("data", {}).get("webhooks", [])]

    def delete_webhook(self, webhook_id: str) -> None:
        """Delete a registered webhook."""
        self._request("DELETE", f"/webhooks/{webhook_id}")

    def trigger_webhook(
        self,
        webhook_id: str,
        secret: str,
        payload: dict[str, Any],
        *,
        sign: bool = True,
    ) -> dict[str, Any]:
        """Trigger a webhook externally (used by CI/CD tools).

        Sends ``X-Cloy-Webhook-Secret`` and, when ``sign=True``, an optional
        ``X-Cloy-Signature: sha256=<hex>`` HMAC over the JSON body.

        Args:
            webhook_id: Registered webhook ID.
            secret: Webhook secret from registration.
            payload: Trigger payload (e.g. CI event metadata).
            sign: Whether to include HMAC signature header (default True).

        Returns:
            API response dict with trigger result.

        Example:
            >>> client.trigger_webhook("wh_abc", "whsec_...", {"ref": "main"})
        """
        import hashlib
        import hmac

        url = f"{self._base_url}/api/v1/pipeline/webhooks/{webhook_id}/trigger"
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers: dict[str, str] = {
            "X-Cloy-Webhook-Secret": secret,
            "Content-Type": "application/json",
        }
        if sign:
            digest = hmac.new(secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
            headers["X-Cloy-Signature"] = f"sha256={digest}"
        try:
            resp = self._http.post(url, content=body_bytes, headers=headers)
            data = resp.json()
            if not resp.is_success:
                raise CloyApiError.from_response(
                    str(data.get("detail", resp.reason_phrase)),
                    resp.status_code,
                    data,
                )
            return cast(dict[str, Any], data)
        except httpx.RequestError as e:
            raise CloyApiError(f"Network error: {e}", 0) from e

    # =========================================================================
    # CATALOG + METRICS
    # =========================================================================

    def list_personas(self) -> dict[str, Any]:
        """List all available agent personas."""
        resp = self._request("GET", "/personas")
        return cast(dict[str, Any], resp.get("data", {}).get("personas", {}))

    def list_tools(self) -> dict[str, Any]:
        """List all supported security tool formats for ingestion."""
        resp = self._request("GET", "/tools")
        return cast(dict[str, Any], resp.get("data", {}).get("tools", {}))

    def get_metrics(self) -> dict[str, Any]:
        """Get pipeline usage metrics for the tenant."""
        resp = self._request("GET", "/metrics")
        return cast(dict[str, Any], resp.get("data", {}))

    def get_template(self, platform: str) -> dict[str, Any]:
        """Get a CI/CD template for a platform (github, gitlab, jenkins, etc.)."""
        resp = self._request("GET", f"/templates/{platform}")
        return cast(dict[str, Any], resp.get("data", resp))

    def health(self) -> dict[str, str]:
        """Check pipeline API health."""
        resp = self._request("GET", "/health")
        return cast(dict[str, str], resp.get("data", resp))

    # =========================================================================
    # RUN MANAGEMENT (extended)
    # =========================================================================

    def list_runs(
        self,
        status: Optional[str] = None,
        persona: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        since: Optional[str] = None,
        until: Optional[str] = None,
    ) -> dict[str, Any]:
        """List pipeline runs with optional filters and pagination.

        Returns:
            dict with keys: runs (list), total (int), hasMore (bool)
        """
        params: dict[str, str] = {"limit": str(limit), "offset": str(offset)}
        if status:
            params["status"] = status
        if persona:
            params["persona"] = persona
        if since:
            params["since"] = since
        if until:
            params["until"] = until
        resp = self._request("GET", "/runs", params=params)
        return cast(dict[str, Any], resp.get("data", resp))

    def compare_runs(self, run_id1: str, run_id2: str) -> dict[str, Any]:
        """Compare findings between two pipeline runs.

        Returns:
            dict with keys: baseline, target, newFindings, fixedFindings,
            regressedFindings, unchanged, summary
        """
        raise CloyNotSupportedError("compare_runs is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    def retry_run(self, run_id: str, **overrides: Any) -> dict[str, Any]:
        """Retry a failed or cancelled pipeline run with the same parameters.

        Args:
            run_id: ID of the run to retry.
            **overrides: Optional field overrides (persona, target, max_iterations, etc.)

        Returns:
            dict with keys: runId, status, etc.
        """
        raise CloyNotSupportedError("retry_run is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    def export_findings(
        self,
        run_id: str,
        format: str = "json",
    ) -> str:
        """Export findings from a completed run as a string.

        Args:
            run_id: Completed pipeline run ID.
            format: One of "json", "csv", "sarif", "markdown".

        Returns:
            String content of the exported findings.
        """
        raise CloyNotSupportedError("export_findings is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    @staticmethod
    def to_csv(result: RunResult) -> str:
        """Format findings as CSV string (delegates to :mod:`cloy.formatters`).

        Args:
            result: Completed pipeline run result.

        Returns:
            CSV string with ``location`` and ``cweId`` columns.
        """
        from .formatters import from_run_result, to_csv as _format_csv

        return _format_csv(from_run_result(result))

    @staticmethod
    def to_markdown(result: RunResult) -> str:
        """Format findings as GitHub-flavored Markdown (delegates to :mod:`cloy.formatters`).

        Args:
            result: Completed pipeline run result.

        Returns:
            Markdown report string.
        """
        from .formatters import from_run_result, to_markdown as _format_markdown

        return _format_markdown(from_run_result(result))

    def iter_runs(
        self,
        status: Optional[str] = None,
        persona: Optional[str] = None,
        page_size: int = 50,
        since: Optional[str] = None,
    ) -> Iterator[list[dict[str, Any]]]:
        """Iterate through all pages of pipeline runs as batches.

        Example::
            for batch in client.iter_runs(status="completed"):
                process(batch)
        """
        offset = 0
        while True:
            page = self.list_runs(
                status=status,
                persona=persona,
                limit=page_size,
                offset=offset,
                since=since,
            )
            runs = page.get("runs", []) if isinstance(page, dict) else []
            if runs:
                yield runs
            if not page.get("hasMore", False) if isinstance(page, dict) else True:
                break
            offset += page_size

    # =========================================================================
    # SWARMS
    # =========================================================================

    def create_swarm(
        self, strategy: str, configs: list[dict[str, Any]],
    ) -> str:
        """Create a new agent swarm and return the swarm ID."""
        raise CloyNotSupportedError("create_swarm is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    def run_swarm(self, swarm_id: str) -> dict[str, Any]:
        """Execute a swarm and return aggregated results."""
        raise CloyNotSupportedError("run_swarm is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    def get_swarm(self, swarm_id: str) -> dict[str, Any]:
        """Get swarm status and results."""
        raise CloyNotSupportedError("get_swarm is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    # =========================================================================
    # SESSIONS
    # =========================================================================

    def get_session_share_url(self, session_id: str) -> str:
        """Get shareable URL for a live session."""
        raise CloyNotSupportedError("get_session_share_url is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    def list_active_sessions(self, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
        """List currently running agent sessions."""
        raise CloyNotSupportedError("list_active_sessions is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    # =========================================================================
    # SCHEDULES
    # =========================================================================

    def create_schedule(self, config: dict[str, Any]) -> str:
        """Create a scheduled agent run. Returns schedule ID."""
        raise CloyNotSupportedError("create_schedule is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    def list_schedules(self, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
        """List scheduled runs."""
        raise CloyNotSupportedError("list_schedules is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    def delete_schedule(self, schedule_id: str) -> None:
        """Delete a schedule."""
        raise CloyNotSupportedError("delete_schedule is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")


# =============================================================================
# ASYNC CLIENT
# =============================================================================

class AsyncCloyClient:
    """
    Async Cloy Pipeline API client (httpx.AsyncClient).

    Usage:
        async with AsyncCloyClient(api_key="...") as client:
            result = await client.run_and_wait(persona="pentester", target="...")

    Note:
        All POST requests include an Idempotency-Key header
        to prevent duplicate execution on network retry.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        bearer_token: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = DEFAULT_TIMEOUT,
        poll_interval: float = POLL_INTERVAL,
        max_wait: float = MAX_POLL_SECONDS,
        on_request: Optional[Callable[[str, str, dict[str, str]], None]] = None,
        on_response: Optional[Callable[[str, str, int, float, str], None]] = None,
        cache_results: bool = False,
        cache_ttl_secs: float = 30.0,
        api_key_provider: Optional[Callable[[], str]] = None,
        on_warning: Optional[SdkWarningHandler] = None,
    ) -> None:
        """Initialize the AsyncCloyClient.

        Args:
            api_key: Cloy pipeline API key (``cloy_sk_*``). Can also be set via
                the ``CLOY_API_KEY`` environment variable.
            bearer_token: JWT bearer token. Alternative to api_key. Can also be
                set via the ``CLOY_BEARER_TOKEN`` environment variable.
            base_url: Base URL for the Cloy API. Defaults to
                ``https://api.clovinsec.com``. Can also be set via
                ``CLOY_BASE_URL``.
            timeout: HTTP request timeout in seconds (default 30.0).
            poll_interval: Polling interval in seconds for status polling (default 5.0).
            max_wait: Maximum wait time in seconds for long-running operations
                (default 1800).
            on_request: Optional callback ``(method, path, headers)`` called before
                each request.
            on_response: Optional callback ``(method, path, status, duration, request_id)``
                called after each response.
            cache_results: Cache RunResult objects in memory (default False).
            cache_ttl_secs: TTL for cached results in seconds (default 30.0).

        Raises:
            ValueError: If neither api_key nor bearer_token is provided, or if
                the API key format is invalid.
        """
        resolved_key = api_key or os.environ.get("CLOY_API_KEY", "")
        resolved_bearer = bearer_token or os.environ.get("CLOY_BEARER_TOKEN", "")
        if api_key_provider is None and not resolved_key and not resolved_bearer:
            raise CloyAuthError(
                "Cloy API key or bearer token is required. "
                "Set CLOY_API_KEY / CLOY_BEARER_TOKEN or pass api_key=/bearer_token=/api_key_provider="
            )
        if resolved_key:
            resolved_key = validate_api_key(resolved_key)
        self._api_key = resolved_key
        self._bearer_token = resolved_bearer
        self._on_warning = on_warning
        env_base = os.environ.get("CLOY_BASE_URL") or os.environ.get("CLOY_API_URL")
        self._base_url = (base_url or env_base or DEFAULT_BASE_URL).rstrip("/")
        self._timeout = timeout
        self._poll_interval = poll_interval
        self._max_wait = max_wait
        self._on_request = on_request
        self._on_response = on_response
        self._cache_results = cache_results
        self._cache_ttl_secs = cache_ttl_secs
        self._last_request_id: str = ""
        self._cache: dict[str, tuple[RunResult, float]] = {}
        self._event_handlers: dict[str, list[SdkEventHandler]] = {}
        auth_headers: dict[str, str] = (
            {}
            if api_key_provider is not None
            else build_auth_headers(api_key=self._api_key, bearer_token=self._bearer_token)
        )
        self._http = httpx.AsyncClient(
            base_url=self._base_url,
            headers={
                **auth_headers,
                **SDK_HEADERS,
            },
            auth=KeyProviderAuth(api_key_provider) if api_key_provider is not None else None,
            timeout=self._timeout,
        )

    def __repr__(self) -> str:
        return f"AsyncCloyClient(base_url={self._base_url!r})"

    async def aclose(self) -> None:
        """Close the underlying async httpx client and release resources."""
        await self._http.aclose()

    async def __aenter__(self) -> "AsyncCloyClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    # =========================================================================
    # EVENT SYSTEM
    # =========================================================================

    def on(self, event: SdkEventType, handler: SdkEventHandler) -> None:
        """Register an SDK event handler (async client).

        Args:
            event: Event type to listen for.
            handler: Callable receiving ``{"type": event, "data": ...}``.
        """
        self._event_handlers.setdefault(event, []).append(handler)

    def off(self, event: SdkEventType, handler: SdkEventHandler) -> None:
        """Unregister a previously registered event handler.

        Args:
            event: Event type the handler was registered for.
            handler: The handler to remove.
        """
        self._event_handlers.get(event, []).remove(handler)

    def _emit(self, event: SdkEventType, data: dict[str, Any]) -> None:
        """Dispatch an SDK event to registered handlers.

        Args:
            event: Event type (``AsyncCloyClient.on`` / ``_request``).
            data: Event payload dict.
        """
        payload: dict[str, Any] = {"type": event, "data": data}
        for handler in self._event_handlers.get(event, []):
            try:
                handler(payload)
            except Exception as exc:
                logger.error(
                    "[cloy-sdk] SdkEventHandler for %r raised: %s",
                    event,
                    exc,
                    exc_info=True,
                )

    async def _request(
        self,
        method: str,
        path: str,
        body: Optional[dict[str, Any]] = None,
        params: Optional[dict[str, str]] = None,
        idempotency_key: Optional[str] = None,
        timeout: Optional[float] = None,
    ) -> dict[str, Any]:
        import asyncio as _asyncio
        url = f"/api/v1/pipeline{path}"
        req_id = secrets.token_urlsafe(16)
        extra_headers: dict[str, str] = {
            **SDK_HEADERS,
            "X-Cloy-Request-Id": req_id,
        }
        req_timeout = timeout if timeout is not None else _REQUEST_TIMEOUT.get()
        send_opts: dict[str, Any] = {} if req_timeout is None else {"timeout": req_timeout}
        self._last_request_id = req_id
        if method in IDEMPOTENT_METHODS:
            extra_headers["Idempotency-Key"] = idempotency_key or secrets.token_urlsafe(24)

        request_data: dict[str, Any] = {
            "method": method, "path": path, "headers": extra_headers,
            "body": body, "params": params,
        }
        self._emit("request", request_data)
        if self._on_request:
            self._on_request(method, path, extra_headers)
        start = time.monotonic()

        last_exc: Exception = CloyApiError("No attempts made", 0)
        resp: httpx.Response | None = None
        for attempt in range(MAX_RETRIES + 1):
            try:
                resp = await self._http.request(method, url, json=body, params=params, headers=extra_headers, **send_opts)
            except httpx.TimeoutException as e:
                self._emit("error", {"method": method, "path": path, "error": str(e), "type": "timeout"})
                raise CloyApiError(f"Request timed out: {e}", 0) from e
            except httpx.RequestError as e:
                self._emit("error", {"method": method, "path": path, "error": str(e), "type": "network"})
                raise CloyApiError(f"Network error: {e}", 0) from e

            if resp.status_code == 429:
                self._emit("rate_limited", {"method": method, "path": path, "status": resp.status_code})

            emit_sdk_signals(resp, self._on_warning)
            if not should_retry(method, resp.status_code, explicit_idempotency_key=idempotency_key is not None):
                break

            if attempt == MAX_RETRIES:
                last_exc = CloyApiError(
                    f"Server error after {MAX_RETRIES} retries (request_id: {req_id})",
                    resp.status_code,
                    {},
                )
                self._emit("error", {"method": method, "path": path, "status": resp.status_code, "attempts": attempt + 1})
                if self._on_response:
                    self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)
                break

            delay = retry_delay(attempt, resp)
            self._emit("retry", {"method": method, "path": path, "status": resp.status_code, "attempt": attempt + 1, "delay": delay})
            await _asyncio.sleep(delay)
        else:
            if resp is not None and self._on_response:
                self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)
            raise last_exc

        if resp is None:
            raise last_exc

        data = parse_response_json(
            resp,
            include_text_detail=True,
            error_factory=CloyApiError,
        )

        if self._on_response:
            self._on_response(method, path, resp.status_code, time.monotonic() - start, self._last_request_id)

        self._emit("response", {"method": method, "path": path, "status": resp.status_code, "duration": time.monotonic() - start})

        if not resp.is_success:
            msg = data.get("detail") or data.get("message") or resp.reason_phrase
            exc = CloyApiError.from_response(f"{str(msg)} (request_id: {req_id})", resp.status_code, data)
            self._emit("error", {"method": method, "path": path, "status": resp.status_code, "error": str(exc)})
            raise exc

        return data

    @property
    def last_request_id(self) -> str:
        """Request ID of the most recent API call."""
        return self._last_request_id

    async def start_run(self, persona: str, target: str, **kwargs: Any) -> dict[str, Any]:
        """Start a new pipeline run (async).

        Args:
            persona: Agent persona for the scan.
            target: URL or target to scan.
            **kwargs: Additional keyword arguments (scan_type, run_type, etc.).

        Returns:
            dict with runId and sessionId.

        Raises:
            ValueError: If the target is invalid or unsafe.
        """
        if not validate_target(target):
            raise ValueError(f"Invalid or unsafe target: {target}")
        extra = normalize_pipeline_kwargs(dict(kwargs))
        body: dict[str, Any] = {"persona": persona, "target": target, **extra}
        return _normalize_start_run_response(await self._request("POST", "/runs", body))

    async def get_run_status(self, run_id: str) -> RunStatus:
        """Get current status of a pipeline run (async).

        Args:
            run_id: ID of the run to check.

        Returns:
            RunStatus with current progress and state.
        """
        resp = await self._request("GET", f"/runs/{run_id}")
        return RunStatus.from_dict(resp.get("data", resp))

    async def get_run_results(self, run_id: str) -> RunResult:
        """Get full results of a completed pipeline run (async).

        Args:
            run_id: ID of the completed run.

        Returns:
            RunResult with findings and summary.
        """
        if self._cache_results:
            cached = self._cache.get(run_id)
            if cached and cached[1] > time.monotonic():
                return cached[0]
        resp = await self._request("GET", f"/runs/{run_id}/results")
        result = RunResult.from_dict(resp.get("data", resp))
        if self._cache_results:
            self._cache[run_id] = (result, time.monotonic() + self._cache_ttl_secs)
        return result

    async def cancel_run(self, run_id: str) -> None:
        """Cancel a running or pending pipeline run (async).

        Args:
            run_id: ID of the run to cancel.
        """
        await self._request("POST", f"/runs/{run_id}/cancel")

    async def update_run_status(
        self,
        run_id: str,
        status: str,
        source: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> None:
        """Record the remediation status an incident tool reports for a run (async); see the sync method."""
        body: dict[str, Any] = {"status": status}
        if source:
            body["source"] = source
        if metadata:
            body["metadata"] = metadata
        await self._request("PATCH", f"/runs/{quote(run_id, safe='')}/remediation-status", body)

    async def update_finding_status(
        self,
        finding_id: str,
        status: str,
        source: Optional[str] = None,
        run_id: Optional[str] = None,
        issue_key: Optional[str] = None,
        note: Optional[str] = None,
    ) -> None:
        """Set the status of a finding (async); see the sync method."""
        body: dict[str, Any] = {"status": status}
        for key, value in (("source", source), ("runId", run_id), ("issueKey", issue_key), ("note", note)):
            if value:
                body[key] = value
        await self._request("PATCH", f"/findings/{quote(finding_id, safe='')}/status", body)

    async def wait_run_via_events(
        self,
        run_id: str,
        on_progress: Optional[Callable[[RunStatus], None]] = None,
        max_wait: float = MAX_POLL_SECONDS,
    ) -> RunResult:
        """Prefer SSE ``/runs/{id}/events``; raises CloyApiError on connect failure."""
        path = f"/api/v1/pipeline/runs/{run_id}/events"
        start = time.monotonic()
        buffer = ""
        async with self._http.stream(
            "GET",
            path,
            headers={"Accept": "text/event-stream"},
            timeout=max_wait,
        ) as resp:
            if resp.status_code >= 400:
                raise CloyApiError(f"SSE connect failed: {resp.status_code}", resp.status_code, {})
            async for chunk in resp.aiter_text():
                if time.monotonic() - start > max_wait:
                    raise CloyApiError(f"Run {run_id} timed out after {max_wait}s", 0)
                buffer += chunk
                while "\n\n" in buffer:
                    part, buffer = buffer.split("\n\n", 1)
                    line = next((ln for ln in part.split("\n") if ln.startswith("data: ")), None)
                    if not line:
                        continue
                    payload = json.loads(line[6:])
                    status_str = str(payload.get("status", "")).lower()
                    if on_progress and payload.get("status"):
                        on_progress(RunStatus.from_dict({
                            "runId": run_id,
                            "status": payload.get("status"),
                            "progress": payload.get("progress", 0),
                            "findingsCount": payload.get("findingsCount", 0),
                            "currentPhase": payload.get("currentPhase"),
                        }))
                    if status_str == "completed":
                        return await self.get_run_results(run_id)
                    if status_str in ("failed", "cancelled", "timeout"):
                        raise CloyApiError(
                            f"Pipeline run {run_id} ended with status: {status_str}",
                            0,
                            payload,
                        )
        raise CloyApiError(f"SSE stream closed before run {run_id} completed", 0)

    async def run_and_wait(
        self,
        persona: str,
        target: str,
        on_progress: Optional[Callable[[RunStatus], None]] = None,
        poll_interval: Optional[float] = None,
        max_wait: Optional[float] = None,
        **kwargs: Any,
    ) -> RunResult:
        """Start a scan and poll until completion (async).

        Tries SSE-based event streaming first; continues via polling when
        the SSE connection is unavailable (emits ``retry`` + logs a warning).
        Terminal run failures from SSE are re-raised without polling.

        Args:
            persona: Agent persona for the scan.
            target: URL or target to scan.
            on_progress: Optional callback called on each status update.
            poll_interval: Seconds between status checks (default 5).
            max_wait: Maximum seconds to wait (default 1800 = 30 min).
            **kwargs: Additional keyword arguments for start_run.

        Returns:
            RunResult with findings, summary, and duration.

        Raises:
            CloyApiError: If the scan fails or times out.
        """
        import asyncio

        start_resp = await self.start_run(persona=persona, target=target, **kwargs)
        run_id: str = start_resp.get("data", {}).get("runId", start_resp.get("runId", ""))
        if not run_id:
            raise CloyApiError("Failed to get runId", 0, start_resp)

        effective_poll = poll_interval if poll_interval is not None else self._poll_interval
        effective_max = max_wait if max_wait is not None else self._max_wait

        try:
            return await self.wait_run_via_events(run_id, on_progress=on_progress, max_wait=effective_max)
        except CloyApiError as err:
            if _TERMINAL_RUN_STATUS_RE.search(err.message):
                raise
            reason = err.message
            self._emit(
                "retry",
                {
                    "method": "GET",
                    "path": f"/runs/{run_id}/events",
                    "reason": "sse_unavailable",
                    "error": reason,
                },
            )
            logger.warning(
                "[cloy-sdk] SSE wait failed for run %s; continuing via polling: %s",
                run_id,
                reason,
            )

        start_time = asyncio.get_event_loop().time()
        poll_interval_current = max(effective_poll, POLL_INTERVAL_MIN)
        while asyncio.get_event_loop().time() - start_time < effective_max:
            await asyncio.sleep(poll_interval_current)
            status = await self.get_run_status(run_id)
            if on_progress:
                on_progress(status)
            if status.status == "completed":
                return await self.get_run_results(run_id)
            if status.status in ("failed", "cancelled", "timeout"):
                raise CloyApiError(
                    f"Pipeline run {run_id} ended with status: {status.status}",
                    0,
                    status,
                )
            if status.status in ("running", "pending"):
                poll_interval_current = min(poll_interval_current + 0.5, POLL_INTERVAL_MAX)
            else:
                poll_interval_current = max(effective_poll, POLL_INTERVAL_MIN)

        raise CloyApiError(f"Run {run_id} timed out after {effective_max}s", 0)

    async def ingest(self, tool: str, data: Any, **kwargs: Any) -> IngestResult:
        """Ingest security tool output for AI analysis (async).

        Args:
            tool: Security tool name (e.g. "nmap", "burp", "zap").
            data: Tool output data (string or dict).
            **kwargs: Additional keyword arguments (target, metadata, tool_name, analysis_persona, callback_url).

        Returns:
            IngestResult with ingestion statistics.
        """
        body = normalize_ingest_body(
            tool, data, kwargs.get("target"), kwargs.get("metadata"),
            tool_name=kwargs.get("tool_name"), analysis_persona=kwargs.get("analysis_persona"),
            callback_url=kwargs.get("callback_url"),
        )
        resp = await self._request("POST", "/ingest", body)
        return IngestResult.from_dict(resp.get("data", resp))

    async def list_runs(
        self,
        status: Optional[str] = None,
        persona: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        since: Optional[str] = None,
        until: Optional[str] = None,
    ) -> dict[str, Any]:
        """List pipeline runs with optional filters and pagination (async).

        Args:
            status: Filter by run status.
            persona: Filter by agent persona.
            limit: Maximum runs per page.
            offset: Pagination offset.
            since: ISO 8601 start timestamp.
            until: ISO 8601 end timestamp.

        Returns:
            dict with keys: runs (list), total (int), hasMore (bool)
        """
        params: dict[str, str] = {"limit": str(limit), "offset": str(offset)}
        if status:
            params["status"] = status
        if persona:
            params["persona"] = persona
        if since:
            params["since"] = since
        if until:
            params["until"] = until
        resp = await self._request("GET", "/runs", params=params)
        return cast(dict[str, Any], resp.get("data", resp))

    async def compare_runs(self, run_id1: str, run_id2: str) -> dict[str, Any]:
        """Compare findings between two pipeline runs (async).

        Args:
            run_id1: First run ID (baseline).
            run_id2: Second run ID (target).

        Returns:
            dict with keys: baseline, target, newFindings, fixedFindings,
            regressedFindings, unchanged, summary
        """
        raise CloyNotSupportedError("compare_runs is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    async def retry_run(self, run_id: str, **overrides: Any) -> dict[str, Any]:
        """Retry a failed or cancelled pipeline run with the same parameters (async).

        Args:
            run_id: ID of the run to retry.
            **overrides: Optional field overrides (persona, target, max_iterations, etc.).

        Returns:
            dict with keys: runId, status, etc.
        """
        raise CloyNotSupportedError("retry_run is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    async def export_findings(self, run_id: str, format: str = "json") -> str:
        """Export findings from a completed run as a string (async).

        Args:
            run_id: Completed pipeline run ID.
            format: One of "json", "csv", "sarif", "markdown".

        Returns:
            String content of the exported findings.
        """
        raise CloyNotSupportedError("export_findings is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    async def get_metrics(self) -> dict[str, Any]:
        """Get pipeline usage metrics for the tenant (async).

        Returns:
            dict with usage metrics.
        """
        resp = await self._request("GET", "/metrics")
        return cast(dict[str, Any], resp.get("data", {}))

    async def health(self) -> dict[str, str]:
        """Check pipeline API health (async).

        Returns:
            dict with health status.
        """
        resp = await self._request("GET", "/health")
        return cast(dict[str, str], resp.get("data", resp))

    # =========================================================================
    # SWARMS
    # =========================================================================

    async def create_swarm(
        self, strategy: str, configs: list[dict[str, Any]],
    ) -> str:
        """Create a new agent swarm and return the swarm ID (async).

        Args:
            strategy: Swarm coordination strategy.
            configs: List of agent configuration dicts.

        Returns:
            Swarm ID string.
        """
        raise CloyNotSupportedError("create_swarm is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    async def run_swarm(self, swarm_id: str) -> dict[str, Any]:
        """Execute a swarm and return aggregated results (async).

        Args:
            swarm_id: ID of the swarm to execute.

        Returns:
            dict with aggregated swarm results.
        """
        raise CloyNotSupportedError("run_swarm is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    async def get_swarm(self, swarm_id: str) -> dict[str, Any]:
        """Get swarm status and results (async).

        Args:
            swarm_id: ID of the swarm.

        Returns:
            dict with swarm status and results.
        """
        raise CloyNotSupportedError("get_swarm is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    # =========================================================================
    # SESSIONS
    # =========================================================================

    async def get_session_share_url(self, session_id: str) -> str:
        """Get shareable URL for a live session (async).

        Args:
            session_id: ID of the session to share.

        Returns:
            Shareable URL string.
        """
        raise CloyNotSupportedError("get_session_share_url is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    async def list_active_sessions(self, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
        """List currently running agent sessions (async).

        Args:
            tenant_id: Optional tenant ID filter.

        Returns:
            List of active session dicts.
        """
        raise CloyNotSupportedError("list_active_sessions is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    # =========================================================================
    # SCHEDULES
    # =========================================================================

    async def create_schedule(self, config: dict[str, Any]) -> str:
        """Create a scheduled agent run (async).

        Args:
            config: Schedule configuration dict.

        Returns:
            Schedule ID string.
        """
        raise CloyNotSupportedError("create_schedule is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    async def list_schedules(self, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
        """List scheduled runs (async).

        Args:
            tenant_id: Optional tenant ID filter.

        Returns:
            List of schedule dicts.
        """
        raise CloyNotSupportedError("list_schedules is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")

    async def delete_schedule(self, schedule_id: str) -> None:
        """Delete a schedule (async).

        Args:
            schedule_id: ID of the schedule to delete.
        """
        raise CloyNotSupportedError("delete_schedule is not available with an API key: the platform has no API-key route for it (dashboard sessions only, or not implemented)")


# =============================================================================
# UTILS
# =============================================================================

def _camel(snake: str) -> str:
    """Convert snake_case to camelCase for API request bodies."""
    parts = snake.split("_")
    return parts[0] + "".join(p.title() for p in parts[1:])
