"""cloy/gateway/clientGateway.py — SDK client gateway for provider proxy mode.

Responsibility:
    SDK client gateway that overrides provider base URLs to route through the
    CLOY gateway proxy, authenticates with a tenant JWT for control-plane
    APIs, syncs policy with TTL cache, batches events (with an offline
    re-queue), runs a background heartbeat/policy-sync loop, scans outbound
    prompt payloads with a local DLP hook, and fails closed when the backend
    is unreachable.

Usage:
    from cloy.gateway import ClientGateway

    gw = ClientGateway()
    await gw.register(platform="python-sdk", version="1.0.0", device_fingerprint="...")
    policy = await gw.getPolicy()
    await gw.startHeartbeat()
    verdict = await gw.scanPrompt({"messages": [{"role": "user", "content": "..."}]})
    overrides = gw.getProviderOverrides()  # point AI SDK base URLs here
    response = await gw.proxyRequest("openai", "chat/completions", "POST", body={...})

Note:
    Token is stored in memory only and never logged. All client-side code
    fails closed when it cannot reach the backend — cached policy is enforced,
    and if no cache exists the default is DENY for outbound AI calls.
    ``evaluateAction`` resolves enforcement per policy mode; with a stale or
    missing bundle HIGH-risk actions fail closed to block while the rest stay
    monitor. DLP findings never carry matched values.

    Auth contract (current backend):
      - /api/v1/gateway/client/* → Authorization: Bearer <JWT or a cloy_ API key>
        + X-Client-Token + DPoP when the session enrolled a client-held key.
        An unattended app should use an API key scoped ``gateway:client``: it is accepted by
        register, policy, events and heartbeat only (the backend guard is built; the key
        service must list the scope as an owner-granted key scope, see the Gateway doc, G-12).
        A key whose scopes are ``gateway:view`` also works but can read events too. Read from
        the code, not yet run against a live backend.
      - /gateway/proxy/* → Cloy-Gateway-Key (CLOY_GATEWAY_PROXY_API_KEY)
      - client_token from register is session material, not a JWT replacement
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union, cast

import httpx

from ..constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, SDK_HEADERS
from ..dpop import DpopKey, create_dpop_proof
from ..entitlements import (
    format_entitlement_http_error,
    format_monitor_only_message,
)
from ..proxy_identity import merge_proxy_identity_headers

logger = logging.getLogger(__name__)

_DEFAULT_POLICY_TTL = 300
_EVENT_BATCH_SIZE = 50
_EVENT_FLUSH_INTERVAL = 30.0
_MAX_QUEUED_EVENTS = 500
_HEARTBEAT_MIN_INTERVAL = 5.0
_HEARTBEAT_MAX_INTERVAL = 3600.0

# Durable event spool — events persist to a SQLite WAL file so a process
# crash loses nothing; rows are deleted only after a successful upload ack.
_SPOOL_MAX_ROWS = 10_000
_SPOOL_MAX_BYTES = 64 * 1024 * 1024
_SPOOL_MAX_BYTES_ENV = "CLOY_GATEWAY_SPOOL_MAX_BYTES"
_SPOOL_DISABLE_VALUES = frozenset({"off", "none", "disabled", "false", "0"})

# Upload statuses worth an offline re-queue: transport failure (0), request
# timeout (408), throttling (429), and any server-side 5xx. Permanent
# rejections (401/403/404/422) are surfaced to the caller instead of looping.
_RETRYABLE_UPLOAD_STATUS = frozenset({0, 408, 429})

_STATUS_HINTS = {
    401: "Unauthorized — valid JWT required for gateway client APIs",
    403: "Forbidden — permission or feature flag denied (fail-closed)",
    404: "Not found — session or resource missing",
    409: "Conflict — resource state conflict",
    422: "Unprocessable entity — check session_id and request schema",
}

# ── Local prompt DLP scan (stdlib re only — dependency-free) ──
# Findings never carry the matched value — type/subtype/spans only, matching
# the backend sanitizer contract (raw secrets never leave the process).
# Confidence mirrors the browser extension scanner so verdicts bucket
# identically in DLP metrics: >= 0.9 block-eligible, >= 0.7 warn, else allow.
_DLP_SCAN_MAX_CHARS = 20000
_DLP_SCAN_WINDOW_OVERLAP = 256
_DLP_SCAN_HARD_MAX_CHARS = 400_000
_DLP_MAX_FINDINGS = 50

_DLP_PATTERNS: List[Tuple[str, str, float, "re.Pattern[str]"]] = [
    ("secret", "private_key", 0.99, re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("secret", "cloud_access_key", 0.98, re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("credential", "jwt_token", 0.92, re.compile(
        r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    )),
    ("secret", "connection_string", 0.9, re.compile(
        r"\b(?:postgres|mysql|mongodb|redis)://[^\s]{10,}:[^\s]{10,}@", re.IGNORECASE
    )),
    ("financial", "credit_card", 0.92, re.compile(
        r"\b(?:4\d{3}|5[1-5]\d{2})[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b"
    )),
    ("financial", "credit_card", 0.92, re.compile(
        r"\b3[47]\d{2}[\s-]?\d{6}[\s-]?\d{5}\b"
    )),
    ("pii", "ssn", 0.95, re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credential", "bearer_token", 0.85, re.compile(
        r"[Bb]earer\s+[A-Za-z0-9\-_.=]{20,}"
    )),
    ("api_key", "generic", 0.8, re.compile(
        r"\b(?:api[_-]?key|apikey|token|secret)[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9_\-]{20,}",
        re.IGNORECASE,
    )),
    ("credential", "password", 0.75, re.compile(
        r"\b(?:password|passwd|pwd)[\"']?\s*[:=]\s*[\"']?[^\s'\"<>]{8,}",
        re.IGNORECASE,
    )),
    ("pii", "email", 0.7, re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    )),
]

# Provider slugs are interpolated into proxy URLs — a path-traversal or
# scheme-bearing value must never reach URL construction (SSRF hardening).
_PROVIDER_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

# Provider route slugs served by /gateway/proxy/v1/{provider} (mirrors the
# CLI local proxy's provider map).
_KNOWN_PROXY_PROVIDERS: Tuple[str, ...] = (
    "openai",
    "anthropic",
    "google",
    "deepinfra",
    "groq",
    "mistral",
    "cohere",
)


def _dlp_severity(confidence: float) -> str:
    """Map a finding confidence to the shared severity vocabulary."""
    if confidence >= 0.9:
        return "critical"
    if confidence >= 0.7:
        return "high"
    return "medium"


def _scan_dlp_text(text: str) -> Tuple[List[Dict[str, Any]], str, int]:
    """Scan text for sensitive data across successive overlapping windows.

    The whole input is scanned — in _DLP_SCAN_MAX_CHARS windows with a small
    overlap so boundary-spanning matches are caught exactly once — up to
    _DLP_SCAN_HARD_MAX_CHARS. Anything beyond the hard cap is NOT scanned and
    is reported via ``unscanned_tail_chars``; callers must not treat the
    redacted text as verified-safe for that tail.

    Args:
        text: Text to scan.

    Returns:
        (findings, redacted_text, unscanned_tail_chars) — findings carry
        type/subtype/confidence/severity/index/length only (never the matched
        value); redacted_text replaces each matched span with
        ``[REDACTED:<subtype>]``.
    """
    scanLimit = min(len(text), _DLP_SCAN_HARD_MAX_CHARS)
    rawSpans: List[Tuple[int, int, Dict[str, Any]]] = []
    windowStart = 0
    while windowStart < scanLimit:
        windowEnd = min(scanLimit, windowStart + _DLP_SCAN_MAX_CHARS)
        window = text[windowStart:windowEnd]
        for ptype, subtype, confidence, pattern in _DLP_PATTERNS:
            for match in pattern.finditer(window):
                rawSpans.append(
                    (
                        windowStart + match.start(),
                        windowStart + match.end(),
                        {"type": ptype, "subtype": subtype, "confidence": confidence},
                    )
                )
        if windowEnd >= scanLimit:
            break
        windowStart = windowEnd - _DLP_SCAN_WINDOW_OVERLAP
    unscannedTail = max(0, len(text) - scanLimit)
    # The same secret seen in two adjacent windows produces exact-duplicate
    # spans — collapse those. Genuinely overlapping hits from different
    # patterns (JWT inside a Bearer header) both stay in the report; only
    # the replacement step merges spans so offsets cannot corrupt.
    seen: set[tuple[int, int, str]] = set()
    deduped: List[Tuple[int, int, Dict[str, Any]]] = []
    for start, end, meta in rawSpans:
        key = (start, end, str(meta["subtype"]))
        if key in seen:
            continue
        seen.add(key)
        deduped.append((start, end, meta))
    deduped.sort(key=lambda span: span[0])
    deduped = deduped[:_DLP_MAX_FINDINGS]
    findings = [
        {
            "type": meta["type"],
            "subtype": meta["subtype"],
            "confidence": meta["confidence"],
            "severity": _dlp_severity(float(meta["confidence"])),
            "index": start,
            "length": end - start,
        }
        for start, end, meta in deduped
    ]
    # Overlapping matches must be merged before replacement — applying both
    # would shift the second span's offsets and corrupt the redacted output.
    spans = sorted(
        deduped,
        key=lambda span: (span[0], -(span[1] - span[0]), -float(span[2]["confidence"])),
    )
    merged: List[Tuple[int, int, Dict[str, Any]]] = []
    for start, end, meta in spans:
        if merged and start < merged[-1][1]:
            prevStart, prevEnd, prevMeta = merged[-1]
            if end > prevEnd:
                # Overlap extends past the previous span — widen it, keeping
                # the higher-confidence subtype for the replacement marker.
                if float(meta["confidence"]) > float(prevMeta["confidence"]):
                    prevMeta = meta
                merged[-1] = (prevStart, end, prevMeta)
            continue
        merged.append((start, end, meta))
    redacted = text[:scanLimit]
    for start, end, meta in reversed(merged):
        redacted = (
            redacted[:start] + f"[REDACTED:{meta['subtype']}]" + redacted[end:]
        )
    return findings, redacted + text[scanLimit:], unscannedTail


def _dlp_worst_confidence(findings: List[Dict[str, Any]]) -> float:
    """Return the highest finding confidence (0.0 when clean)."""
    return max((float(f.get("confidence") or 0.0) for f in findings), default=0.0)


def _resolveGatewaySpoolPath() -> Optional[str]:
    """Resolve the durable event spool path; None when explicitly disabled.

    ``CLOY_GATEWAY_SPOOL_PATH`` wins (``off``/``none``/``disabled``/``false``/
    ``0`` disable the spool); otherwise the spool lives under
    ``CLOY_DATA_DIR`` or ``~/.cloy`` — the shared cloy state root.
    """
    raw = (os.getenv("CLOY_GATEWAY_SPOOL_PATH") or "").strip()
    if raw:
        if raw.lower() in _SPOOL_DISABLE_VALUES:
            return None
        return str(Path(raw).expanduser())
    data_dir = (os.getenv("CLOY_DATA_DIR") or "").strip()
    root = Path(data_dir).expanduser() if data_dir else Path.home() / ".cloy"
    return str(root / "gateway-spool.db")


def _spoolMaxBytes() -> int:
    """Return the gateway spool total stored-byte quota (env-overridable)."""
    raw = (os.getenv(_SPOOL_MAX_BYTES_ENV) or "").strip()
    if raw:
        try:
            value = int(raw)
            if value > 0:
                return value
        except ValueError:
            pass
    return _SPOOL_MAX_BYTES


def _quarantineCorruptSpool(path: str) -> Optional[str]:
    """Rename a confirmed-corrupt spool DB (plus WAL/SHM sidecars) aside.

    Returns the quarantined path, or None when the file probed readable or
    the rename failed — transient errors never trigger a rename.
    """
    if not os.path.exists(path):
        return None
    probe: Optional[sqlite3.Connection] = None
    try:
        probe = sqlite3.connect(path)
        probe.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        return None  # readable — the original failure was not corruption
    except sqlite3.DatabaseError:
        pass
    finally:
        if probe is not None:
            try:
                probe.close()
            except sqlite3.Error:
                pass
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    quarantined = f"{path}.corrupt-{stamp}"
    counter = 0
    while os.path.exists(quarantined):
        counter += 1
        quarantined = f"{path}.corrupt-{stamp}-{counter}"
    try:
        for suffix in ("", "-wal", "-shm", "-journal"):
            sidecar = f"{path}{suffix}"
            if os.path.exists(sidecar):
                os.replace(sidecar, f"{quarantined}{suffix}")
        logger.warning(
            "ClientGateway quarantined corrupt spool db %s -> %s", path, quarantined
        )
        return quarantined
    except OSError as exc:
        logger.warning("ClientGateway corrupt spool quarantine failed %s: %s", path, exc)
        return None


class _GatewayEventSpool:
    """SQLite WAL FIFO spool for queued client events (crash durability).

    Rows persist until the backend acks their upload — a process crash
    replays them on the next ``ClientGateway`` instance. All failures raise;
    callers degrade to memory-only queueing so a broken spool never breaks
    telemetry capture.
    """

    _DDL = (
        "CREATE TABLE IF NOT EXISTS gateway_event_spool ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "payload TEXT NOT NULL,"
        "enqueued_at TEXT NOT NULL)"
    )

    def __init__(self, path: str, maxRows: int = _SPOOL_MAX_ROWS) -> None:
        self._path = path
        self._maxRows = maxRows
        self._conn: Optional[sqlite3.Connection] = None
        self._lock = threading.Lock()

    def _connect(self) -> sqlite3.Connection:
        if self._conn is None:
            parent = os.path.dirname(os.path.abspath(self._path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            for attempt in range(2):
                conn = sqlite3.connect(self._path, check_same_thread=False)
                try:
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.execute("PRAGMA synchronous=NORMAL")
                    conn.execute("PRAGMA busy_timeout=5000")
                    conn.execute(self._DDL)
                    conn.commit()
                    # Schema probe — connect() is lazy, so a corrupt file only
                    # surfaces on the first statement touching the DB image.
                    conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
                except sqlite3.DatabaseError:
                    conn.close()
                    if attempt == 0 and _quarantineCorruptSpool(self._path):
                        continue
                    raise
                except Exception:
                    conn.close()
                    raise
                self._conn = conn
                break
        if self._conn is None:
            raise sqlite3.DatabaseError("event spool could not be opened")
        return self._conn

    def append(self, event: Dict[str, Any]) -> int:
        """Insert one event row and return its rowid; enforces row+byte caps."""
        with self._lock:
            conn = self._connect()
            cursor = conn.execute(
                "INSERT INTO gateway_event_spool (payload, enqueued_at) VALUES (?, ?)",
                (json.dumps(event, default=str), datetime.now(timezone.utc).isoformat()),
            )
            rowid = int(cursor.lastrowid or 0)
            cursor = conn.execute(
                "DELETE FROM gateway_event_spool WHERE id NOT IN ("
                "SELECT id FROM gateway_event_spool ORDER BY id DESC LIMIT ?)",
                (self._maxRows,),
            )
            dropped = cursor.rowcount if cursor.rowcount > 0 else 0
            maxBytes = _spoolMaxBytes()
            totalRow = conn.execute(
                "SELECT COALESCE(SUM(LENGTH(payload)), 0) FROM gateway_event_spool"
            ).fetchone()
            totalBytes = int(totalRow[0] or 0) if totalRow else 0
            quotaDropped = 0
            if totalBytes > maxBytes:
                for row in conn.execute(
                    "SELECT id, LENGTH(payload) FROM gateway_event_spool ORDER BY id ASC"
                ).fetchall():
                    if totalBytes <= maxBytes:
                        break
                    conn.execute(
                        "DELETE FROM gateway_event_spool WHERE id = ?", (row[0],)
                    )
                    totalBytes -= int(row[1] or 0)
                    quotaDropped += 1
            conn.commit()
            if dropped:
                logger.warning(
                    "ClientGateway spool overflow — dropped %d oldest rows (cap=%d)",
                    dropped,
                    self._maxRows,
                )
            if quotaDropped:
                logger.warning(
                    "ClientGateway spool byte quota exceeded — dropped %d oldest "
                    "rows (cap=%d bytes)",
                    quotaDropped,
                    maxBytes,
                )
            return rowid

    def readBatch(self, limit: int, excludeIds: Optional[set[int]] = None) -> List[Tuple[int, Dict[str, Any]]]:
        """Return the oldest rows as (rowid, event) pairs, skipping *excludeIds*."""
        with self._lock:
            conn = self._connect()
            rows = conn.execute(
                "SELECT id, payload FROM gateway_event_spool ORDER BY id ASC LIMIT ?",
                (max(limit, 1) * 4,),
            ).fetchall()
        batch: List[Tuple[int, Dict[str, Any]]] = []
        skip = excludeIds or set()
        for rowId, payload in rows:
            if len(batch) >= limit:
                break
            if int(rowId) in skip:
                continue
            try:
                event = json.loads(payload)
            except (ValueError, TypeError):
                event = None
            if not isinstance(event, dict):
                continue
            batch.append((int(rowId), event))
        return batch

    def deleteIds(self, ids: List[int]) -> None:
        """Delete acked rows by primary key."""
        if not ids:
            return
        with self._lock:
            conn = self._connect()
            conn.executemany(
                "DELETE FROM gateway_event_spool WHERE id = ?",
                [(rowId,) for rowId in ids],
            )
            conn.commit()

    def close(self) -> None:
        """Close the connection if open."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None


class GatewayApiError(Exception):
    """Raised when the gateway API returns an error response."""

    def __init__(
        self,
        message: str,
        status_code: int = 0,
        missing_module: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.missing_module = missing_module


def enrich_client_event(
    event: Mapping[str, Any],
    session_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Enrich a client DLP event for backend RASP forward (event_id/verdict/data_classes).

    Tenant is auth-scoped — strip any client tenant override.
    """
    raw_evidence = event.get("evidence")
    findings: List[Any] = raw_evidence if isinstance(raw_evidence, list) else []
    safe_findings: List[Dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        safe = {k: v for k, v in finding.items() if k != "value"}
        safe_findings.append(safe)
    data_classes = sorted(
        {
            str(f.get("subtype") or f.get("type") or "").strip()
            for f in safe_findings
            if f.get("subtype") or f.get("type")
        }
    )
    decision = str(event.get("decision") or event.get("verdict") or "allow").lower()
    context: Dict[str, Any] = {}
    for key in ("input", "output"):
        blob = event.get(key)
        if isinstance(blob, dict) and isinstance(blob.get("context"), dict):
            context = blob["context"]
            break
    enriched = dict(event)
    enriched["event_id"] = str(event.get("event_id") or uuid.uuid4().hex)[:128]
    enriched["timestamp"] = event.get("timestamp") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    if session_id and not enriched.get("session_id"):
        enriched["session_id"] = session_id
    enriched["decision"] = decision
    enriched["verdict"] = str(event.get("verdict") or decision).lower()
    enriched["action_taken"] = str(event.get("action_taken") or decision).lower()
    enriched["channel"] = str(
        event.get("channel") or context.get("channel") or event.get("event_type") or "sdk"
    )[:64]
    if not enriched.get("data_classes"):
        enriched["data_classes"] = data_classes
    enriched["evidence"] = safe_findings
    enriched.pop("tenant_id", None)
    enriched.pop("tenantId", None)
    meta = enriched.get("metadata")
    if isinstance(meta, dict):
        clean_meta = dict(meta)
        clean_meta.pop("tenant_id", None)
        clean_meta.pop("tenantId", None)
        enriched["metadata"] = clean_meta
    return enriched


class ClientGateway:
    """SDK client gateway — provider proxy, policy sync, event batching.

    Reads configuration from environment variables:
        CLOY_GATEWAY_BASE_URL — Gateway API base URL (default: DEFAULT_BASE_URL).
        CLOY_GATEWAY_TOKEN — Tenant JWT for /api/v1/gateway/client/* auth.
        CLOY_GATEWAY_PROXY_API_KEY — Key for /gateway/proxy Cloy-Gateway-Key.
        CLOY_GATEWAY_MODEL_ALLOWLIST — Comma-separated allowed model IDs.
        CLOY_GATEWAY_POLICY_TTL — Policy cache TTL in seconds (default: 300).
        client_dpop_key: Optional pre-provisioned session key; omitted means a
            fresh DPoP key is generated for each registration.
    """

    def __init__(
        self,
        base_url: Optional[str] = None,
        token: Optional[str] = None,
        model_allowlist: Optional[List[str]] = None,
        policy_ttl: Optional[int] = None,
        proxy_api_key: Optional[str] = None,
        identity: Optional[Mapping[str, Any]] = None,
        client_dpop_key: Optional[DpopKey] = None,
    ) -> None:
        self._baseUrl = (base_url or os.getenv("CLOY_GATEWAY_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self._token = token or os.getenv("CLOY_GATEWAY_TOKEN", "")
        self._proxyKey = (
            proxy_api_key
            or os.getenv("CLOY_GATEWAY_PROXY_API_KEY", "")
            or self._token
        )
        allowlistEnv = os.getenv("CLOY_GATEWAY_MODEL_ALLOWLIST", "")
        self._modelAllowlist = model_allowlist or (
            [m.strip() for m in allowlistEnv.split(",") if m.strip()] if allowlistEnv else []
        )
        self._policyTtl = policy_ttl or int(os.getenv("CLOY_GATEWAY_POLICY_TTL", str(_DEFAULT_POLICY_TTL)))
        self._sessionId: Optional[str] = None
        self._clientToken: str = ""
        self._clientDpopKey = client_dpop_key
        # Fail-closed: GenAI session DLP enforce only when backend says entitled:true.
        self._entitled: bool = False
        self._policyCache: Optional[Dict[str, Any]] = None
        self._policyCachedAt: float = 0.0
        self._eventBatch: List[Dict[str, Any]] = []
        # Parallel to _eventBatch: the durable spool rowid per event (None for
        # events that never persisted — e.g. injected directly in tests).
        self._eventBatchIds: List[Optional[int]] = []
        self._spool: Optional[_GatewayEventSpool] = None
        self._spoolLoaded: bool = False
        self._spoolUnavailable: bool = False
        self._lastFlush: float = time.monotonic()
        self._client: Optional[httpx.AsyncClient] = None
        self._identity: Optional[Dict[str, Any]] = dict(identity) if identity else None
        self._heartbeatTask: Optional["asyncio.Task[None]"] = None
        self._heartbeatStop: Optional[asyncio.Event] = None

    def set_identity(self, identity: Optional[Mapping[str, Any]]) -> None:
        """Replace or clear identity context used on proxy calls."""
        self._identity = dict(identity) if identity else None

    def get_identity(self) -> Optional[Dict[str, Any]]:
        return self._identity

    def _getHttpClient(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(timeout=DEFAULT_TIMEOUT)
        return self._client

    def _authHeaders(self) -> Dict[str, str]:
        """JWT Bearer for /api/v1/gateway/client/* (getCurrentUser)."""
        headers: Dict[str, str] = {"Content-Type": "application/json", **SDK_HEADERS}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _clientSessionHeaders(self, method: str, requestUrl: str) -> Dict[str, str]:
        """Build the JWT + session-token + optional DPoP headers for client APIs."""
        if not self._sessionId or not self._clientToken:
            raise GatewayApiError("Client session token is unavailable", 401)
        headers = self._authHeaders()
        headers["X-Client-Token"] = self._clientToken
        if self._clientDpopKey is not None:
            headers["DPoP"] = create_dpop_proof(
                self._clientDpopKey,
                method=method,
                url=requestUrl,
                gateway_token=self._clientToken,
                workload_id=self._sessionId,
            )
        return headers

    def _gatewayKeyHeaders(self) -> Dict[str, str]:
        """Cloy-Gateway-Key for /gateway/proxy (env proxy key, not client_token)."""
        headers: Dict[str, str] = {"Content-Type": "application/json", **SDK_HEADERS}
        key = self._proxyKey or self._token
        if key:
            headers["Cloy-Gateway-Key"] = key
        return headers

    def _applyEntitled(self, data: Optional[Dict[str, Any]]) -> None:
        """Apply SKU entitlement — absent/false → not entitled (fail-closed).

        ``entitled:false`` means genai_session_dlp is monitor-only.
        """
        if not isinstance(data, dict):
            self._entitled = False
            return
        if data.get("entitled") is True:
            self._entitled = True
        else:
            # Explicit false OR missing flag → monitor-only / not entitled.
            self._entitled = False
            if "entitled" in data:
                logger.info("ClientGateway: %s", format_monitor_only_message())

    def isEntitled(self) -> bool:
        """Return True only when the backend has confirmed entitled:true."""
        return self._entitled is True

    def enforcement_label(self) -> str:
        """Effective enforcement — entitled=false always stays monitor-only."""
        return "enforce" if self.isEntitled() else "monitor"

    def _raiseHttpError(self, resp: httpx.Response, action: str) -> None:
        """Map HTTP status codes to GatewayApiError with modular module hints."""
        if resp.is_success:
            return
        body: Any = None
        try:
            body = resp.json()
        except (ValueError, TypeError):
            body = {"detail": (resp.text or "")[:200]}
        message, missing = format_entitlement_http_error(
            resp.status_code, action, body, _STATUS_HINTS
        )
        if missing:
            logger.warning("ClientGateway: %s", message)
        raise GatewayApiError(message, resp.status_code, missing_module=missing)

    def getProxyBaseUrl(self, provider: str) -> str:
        """Return the gateway proxy URL for a provider.

        Args:
            provider: Upstream provider name (openai, anthropic, etc.).

        Returns:
            Base URL string for the gateway proxy endpoint.

        Raises:
            GatewayApiError: When the provider slug is not a safe path
                segment (path traversal / scheme injection hardening).
        """
        slug = str(provider or "").strip().lower()
        if not _PROVIDER_SLUG_RE.match(slug):
            raise GatewayApiError(f"Invalid provider slug: {provider!r}", 422)
        return f"{self._baseUrl}/gateway/proxy/v1/{slug}"

    def getProviderOverrides(
        self, providers: Optional[List[str]] = None
    ) -> Dict[str, str]:
        """Return AI SDK base-URL overrides that route through the gateway.

        Point each provider client's ``base_url`` at the returned URL so all
        outbound AI traffic flows through the gateway proxy (base-URL
        override mode — the alternative to HTTP(S)_PROXY routing).

        Args:
            providers: Explicit provider slugs; defaults to the known
                provider route set.

        Returns:
            Mapping of provider slug → gateway proxy base URL.
        """
        names = list(providers) if providers else list(_KNOWN_PROXY_PROVIDERS)
        return {name: self.getProxyBaseUrl(name) for name in names}

    def isPolicyStale(self) -> bool:
        """Check if the cached policy is stale or missing."""
        if self._policyCache is None:
            return True
        return (time.monotonic() - self._policyCachedAt) > self._policyTtl

    def getCachedPolicy(self) -> Optional[Dict[str, Any]]:
        """Return the cached policy bundle, or None if stale/missing (fail-closed)."""
        if self.isPolicyStale():
            return None
        return self._policyCache

    def checkModelAllowlist(self, provider: str, model: str) -> bool:
        """Check if a model is in the allowlist. If no allowlist is set, allow all."""
        if not self._modelAllowlist:
            return True
        return model in self._modelAllowlist

    def _policyModeForAction(
        self, policy: Mapping[str, Any], actionType: str
    ) -> Optional[str]:
        """Resolve the strictest enabled policy mode for one action type.

        Args:
            policy: Cached policy bundle (``policies`` list of rows with
                type/mode/enabled/scope).
            actionType: Gateway policy type (input, output, tool, model,
                data_class, network, client).

        Returns:
            "block" when any matching enabled policy enforces block,
            "monitor" when matching policies are monitor/audit only,
            None when no matching enabled policy exists.
        """
        modes: List[str] = []
        for row in policy.get("policies") or []:
            if not isinstance(row, Mapping) or not row.get("enabled"):
                continue
            rowType = str(row.get("type") or "").strip().lower()
            if rowType != str(actionType).strip().lower():
                continue
            modes.append(str(row.get("mode") or "").strip().lower())
        if any(m == "block" for m in modes):
            return "block"
        if any(m in ("monitor", "audit") for m in modes):
            return "monitor"
        return None

    async def evaluateAction(self, actionType: str, riskLevel: str = "medium") -> str:
        """Resolve the enforcement decision for an action — fail-closed offline.

        Fresh policy: the strictest matching enabled policy mode wins
        (block beats monitor). Stale/missing policy (backend unreachable):
        HIGH-risk actions fail closed to block, everything else stays
        monitor — a stale bundle never silently allows high-risk egress.

        Args:
            actionType: Gateway policy type (input, output, tool, model, ...).
            riskLevel: "high" | "medium" | "low" for the offline fallback.

        Returns:
            "block" or "monitor".
        """
        if self.isPolicyStale():
            try:
                await self.getPolicy()
            except GatewayApiError:
                logger.debug("evaluateAction — policy refresh unavailable (offline)")
        cached = self.getCachedPolicy()
        if cached is not None:
            mode = self._policyModeForAction(cached, actionType)
            if mode is not None:
                return mode
        return "block" if str(riskLevel or "").lower() == "high" else "monitor"

    def _enforceDecision(self, rawDecision: str, mode: str) -> str:
        """Downgrade a raw block verdict when the effective mode is monitor."""
        if rawDecision == "block" and mode != "block":
            return "warn"
        return rawDecision

    @staticmethod
    def _extractPromptTexts(
        payload: Union[str, Mapping[str, Any], List[Any]],
        depth: int = 0,
        budget: Optional[List[int]] = None,
    ) -> List[str]:
        """Collect bounded string values from a prompt payload.

        Args:
            payload: String prompt or a nested dict/list payload (e.g. an
                AI SDK request body).
            depth: Current recursion depth (capped at 4).
            budget: Mutable [remaining] character budget shared across the
                walk — keeps worst-case work bounded.

        Returns:
            List of text blobs (full strings — the scanner bounds per-string
            work with its own window loop and hard cap; truncating here would
            silently drop tails before they are ever scanned).
        """
        if budget is None:
            budget = [_DLP_SCAN_MAX_CHARS * 4]
        if depth > 4 or budget[0] <= 0:
            return []
        if isinstance(payload, str):
            budget[0] -= len(payload)
            return [payload] if payload else []
        texts: List[str] = []
        if isinstance(payload, Mapping):
            values: List[Any] = list(payload.values())
        elif isinstance(payload, list):
            values = list(payload)
        else:
            return []
        for value in values:
            if budget[0] <= 0:
                break
            if isinstance(value, str):
                budget[0] -= len(value)
                if value:
                    texts.append(value)
            elif isinstance(value, (Mapping, list)):
                texts.extend(
                    ClientGateway._extractPromptTexts(value, depth + 1, budget)
                )
        return texts

    async def scanPrompt(
        self,
        payload: Union[str, Mapping[str, Any], List[Any]],
        context: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Local DLP hook for outbound prompt payloads.

        Scans the payload (string or nested AI SDK request body) with the
        stdlib pattern table, resolves the enforcement mode via
        {@link evaluateAction} (fail-closed offline), and queues an
        ``input_check`` client event for every non-allow verdict. Findings
        never carry matched values; only string payloads get redacted text.

        Args:
            payload: Prompt string or nested request payload.
            context: Optional scan context (channel, provider, model, url).

        Returns:
            Dict with decision (allow|warn|block|redact), verdict (raw
            pre-enforcement decision), findings (value-free), risk, mode,
            and redacted_text for fully-scanned string payloads with
            redaction. When ``unscanned_tail_chars`` > 0, redacted_text is
            omitted entirely — the flag already tells the caller the tail is
            unverified, and shipping partially-redacted text invites keying
            off redacted_text alone.
        """
        texts = self._extractPromptTexts(payload)
        findings: List[Dict[str, Any]] = []
        unscannedTail = 0
        for text in texts:
            textFindings, _, textUnscanned = _scan_dlp_text(text)
            unscannedTail = max(unscannedTail, textUnscanned)
            findings.extend(textFindings)
            if len(findings) >= _DLP_MAX_FINDINGS:
                findings = findings[:_DLP_MAX_FINDINGS]
                break
        worst = _dlp_worst_confidence(findings)
        rawDecision = "block" if worst >= 0.9 else ("warn" if worst >= 0.7 else "allow")
        risk = "high" if worst >= 0.9 else ("medium" if worst >= 0.7 else "low")
        mode = await self.evaluateAction("input", risk)
        decision = self._enforceDecision(rawDecision, mode)

        result: Dict[str, Any] = {
            "decision": decision,
            "verdict": rawDecision,
            "risk": risk,
            "mode": mode,
            "findings": findings,
        }
        if isinstance(payload, str) and findings and decision in ("warn", "block"):
            _, redacted, payloadUnscanned = _scan_dlp_text(payload)
            unscannedTail = max(unscannedTail, payloadUnscanned)
            if unscannedTail == 0:
                result["redacted_text"] = redacted
                if decision == "warn":
                    # Monitor-mode downgrade: redact-and-let-through so the
                    # prompt can proceed with sensitive spans stripped. Never
                    # claimed safe while part of the input went unscanned.
                    result["decision"] = "redact"
        if unscannedTail > 0:
            result["unscanned_tail_chars"] = unscannedTail
            if decision == "allow":
                # An unscanned tail must not sail through as a clean allow.
                result["decision"] = "warn"
        if decision != "allow":
            safeContext = {
                str(k): str(v)[:256]
                for k, v in (context or {}).items()
                if isinstance(v, (str, int, float, bool))
            }
            self.queueEvent(
                {
                    "event_type": "input_check",
                    "decision": result["decision"],
                    "verdict": rawDecision,
                    "enforcement": self.enforcement_label(),
                    "channel": str(safeContext.get("channel") or "sdk")[:64],
                    "input": {
                        "text_length": sum(len(t) for t in texts),
                        "context": safeContext,
                    },
                    "evidence": findings,
                }
            )
        return result

    async def register(
        self,
        platform: str = "sdk_python",
        version: str = "",
        device_fingerprint: str = "",
    ) -> Dict[str, Any]:
        """Register this SDK as a gateway client session.

        Args:
            platform: Client platform identifier.
            version: SDK version string.
            device_fingerprint: Device fingerprint hash for attribution.

        Returns:
            Registration response with session_id, client_token, policy_version.
        """
        client = self._getHttpClient()
        dpopKey = self._clientDpopKey or DpopKey.generate()
        body = {
            "platform": platform,
            "version": version,
            "device_fingerprint": device_fingerprint,
            "device_public_jwk": dpopKey.public_jwk,
        }
        try:
            resp = await client.post(
                f"{self._baseUrl}/api/v1/gateway/client/register",
                json=body,
                headers=self._authHeaders(),
            )
            self._raiseHttpError(resp, "Registration")
            data = resp.json()
            self._sessionId = data.get("session_id")
            # Opaque client_token is session material — do not replace JWT Bearer.
            if data.get("client_token"):
                self._clientToken = str(data["client_token"])
                self._clientDpopKey = dpopKey
            # Register response is not a policy bundle unless policies are present.
            if isinstance(data.get("policies"), list):
                self._policyCache = data
                self._policyCachedAt = time.monotonic()
            self._applyEntitled(data)
            return cast(dict[str, Any], data)
        except GatewayApiError:
            raise
        except httpx.HTTPError as exc:
            logger.error("ClientGateway.register failed: %s", exc)
            raise GatewayApiError(f"Registration failed: {exc}", 0) from exc

    async def getApprovalStatus(self, approvalId: str) -> Dict[str, Any]:
        """Read one gateway HITL approval (``GET /api/v1/gateway/hitl/{id}/status``).

        Raises:
            GatewayApiError: 404 when the approval is unknown or belongs to another tenant, 401/403 on auth.
        """
        approval = str(approvalId or "").strip()
        if not approval:
            raise GatewayApiError("approval id is required", 422)
        client = self._getHttpClient()
        requestUrl = f"{self._baseUrl}/api/v1/gateway/hitl/{approval}/status"
        resp = await client.get(requestUrl, headers=self._authHeaders())
        self._raiseHttpError(resp, "HITL approval status")
        data = resp.json()
        return data if isinstance(data, dict) else {}

    async def waitForApproval(
        self,
        approvalId: str,
        *,
        timeoutSeconds: float = 300.0,
        pollSeconds: float = 2.0,
        maxPollSeconds: float = 15.0,
    ) -> Dict[str, Any]:
        """Poll a deferred call's approval until a human decides, failing closed.

        The caller got ``approval_required`` + ``approval_id`` from a deferred gateway decision. Returns
        ``{"outcome": "approved"|"rejected"|"expired"|"timeout"|"unavailable", "approval": {...}}``. Only
        ``approved`` allows the caller to resend the original request once; every other outcome (a rejected,
        expired, already consumed or unknown approval, a timeout, repeated read failures) means do not send it.
        Polling backs off by 1.5x up to ``maxPollSeconds``.
        """
        deadline = time.monotonic() + max(0.0, float(timeoutSeconds))
        delay = max(0.05, float(pollSeconds))
        failures = 0
        last: Dict[str, Any] = {}
        while True:
            try:
                last = await self.getApprovalStatus(approvalId)
                failures = 0
            except GatewayApiError as exc:
                if exc.status_code in (401, 403, 404, 422):
                    return {"outcome": "unavailable", "approval": last, "error": str(exc)}
                failures += 1
                if failures >= 3:
                    return {"outcome": "unavailable", "approval": last, "error": str(exc)}
            except httpx.HTTPError as exc:
                failures += 1
                if failures >= 3:
                    return {"outcome": "unavailable", "approval": last, "error": str(exc)[:200]}
            else:
                status = str(last.get("status") or "").strip().lower()
                if status == "approved":
                    if last.get("consumed") is True:
                        return {"outcome": "rejected", "approval": last, "error": "approval already used"}
                    return {"outcome": "approved", "approval": last}
                if status in ("rejected", "denied", "expired"):
                    return {"outcome": "expired" if status == "expired" else "rejected", "approval": last}
            if time.monotonic() + delay > deadline:
                return {"outcome": "timeout", "approval": last}
            await asyncio.sleep(delay)
            delay = min(float(maxPollSeconds), delay * 1.5)

    async def getPolicy(self) -> Dict[str, Any]:
        """Fetch and cache the policy bundle. Fail-closed if backend unreachable.

        Returns:
            Policy bundle dict with policies list, version, and ttl_seconds.

        Raises:
            GatewayApiError: If the backend is unreachable and no cache exists.
        """
        if not self.isPolicyStale():
            return self._policyCache or {}

        if not self._sessionId:
            raise GatewayApiError(
                "No active session — call register() first (session_id required)",
                422,
            )

        client = self._getHttpClient()
        params = {"session_id": self._sessionId}
        requestUrl = f"{self._baseUrl}/api/v1/gateway/client/policy"
        try:
            resp = await client.get(
                requestUrl,
                params=params,
                headers=self._clientSessionHeaders("GET", requestUrl),
            )
            self._raiseHttpError(resp, "Policy sync")
            data = resp.json()
            self._policyCache = data
            self._policyCachedAt = time.monotonic()
            self._applyEntitled(data)
            return cast(dict[str, Any], data)
        except GatewayApiError as exc:
            if self._policyCache is not None and exc.status_code not in (401, 403):
                logger.warning(
                    "ClientGateway.getPolicy failed (%s) — using cache",
                    exc.status_code,
                )
                return self._policyCache
            raise
        except httpx.HTTPError as exc:
            logger.warning(
                "ClientGateway.getPolicy failed: %s — using cache=%s",
                exc,
                self._policyCache is not None,
            )
            if self._policyCache is not None:
                return self._policyCache
            raise GatewayApiError(f"Policy sync failed and no cache available: {exc}") from exc

    async def uploadEvents(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Upload a batch of client events to the gateway.

        Args:
            events: List of client event payloads.

        Returns:
            Response dict with accepted and emitted counts.
        """
        if not events:
            return {"accepted": 0, "emitted": 0}
        if not self._sessionId:
            raise GatewayApiError(
                "No active session — call register() first (session_id required)",
                422,
            )
        client = self._getHttpClient()
        enriched = [enrich_client_event(evt, self._sessionId) for evt in events]
        body = {"session_id": self._sessionId, "events": enriched}
        requestUrl = f"{self._baseUrl}/api/v1/gateway/client/events"
        try:
            resp = await client.post(
                requestUrl,
                json=body,
                params={"session_id": self._sessionId},
                headers=self._clientSessionHeaders("POST", requestUrl),
            )
            self._raiseHttpError(resp, "Event upload")
            data = resp.json()
            self._applyEntitled(data)
            return cast(dict[str, Any], data)
        except GatewayApiError:
            raise
        except httpx.HTTPError as exc:
            logger.error("ClientGateway.uploadEvents failed: %s", exc)
            raise GatewayApiError(f"Event upload failed: {exc}") from exc

    async def reportMcpToolCall(
        self,
        tool_name: str,
        mcp_server: str,
    ) -> Dict[str, Any]:
        """Submit a bounded tool-call observation without args or results.

        This is an opt-in telemetry hook, not an authorization or enforcement
        point. Calls requiring enforcement must use the Gateway MCP proxy.
        """
        safeToolName = str(tool_name or "")[:128]
        safeMcpServer = str(mcp_server or "")[:128]
        return await self.uploadEvents(
            [
                {
                    "event_type": "tool_call",
                    "decision": "monitor",
                    "channel": "mcp_tool_call",
                    "input": {
                        "context": {
                            "tool_name": safeToolName,
                            "mcp_server": safeMcpServer,
                            "instrumentation": "python_sdk",
                        }
                    },
                    "evidence": [
                        {
                            "type": "mcp_tool_call_observation",
                            "tool_name": safeToolName,
                            "mcp_server": safeMcpServer,
                            "source": "python_sdk",
                        }
                    ],
                }
            ]
        )

    async def heartbeat(self) -> Dict[str, Any]:
        """Send a heartbeat to update last_seen_at.

        Returns:
            Response dict with session_id and last_seen_at.
        """
        if not self._sessionId:
            raise GatewayApiError("No active session — call register() first", 422)
        client = self._getHttpClient()
        requestUrl = f"{self._baseUrl}/api/v1/gateway/client/heartbeat"
        try:
            resp = await client.post(
                requestUrl,
                params={"session_id": self._sessionId},
                headers=self._clientSessionHeaders("POST", requestUrl),
            )
            self._raiseHttpError(resp, "Heartbeat")
            return cast(dict[str, Any], resp.json())
        except GatewayApiError:
            raise
        except httpx.HTTPError as exc:
            logger.error("ClientGateway.heartbeat failed: %s", exc)
            raise GatewayApiError(f"Heartbeat failed: {exc}") from exc

    async def proxyRequest(
        self,
        provider: str,
        path: str,
        method: str = "POST",
        body: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> httpx.Response:
        """Forward a request to the gateway proxy for a provider.

        Args:
            provider: Upstream provider name (openai, anthropic, etc.).
            path: API path after /v1/{provider}/.
            method: HTTP method (default POST).
            body: Request body payload.
            headers: Additional headers.

        Returns:
            httpx.Response from the gateway proxy.

        Raises:
            GatewayApiError: If the gateway proxy is unreachable or returns an error.
        """
        # Fail-closed: check policy before forwarding.
        policy = self.getCachedPolicy()
        if policy is None:
            try:
                await self.getPolicy()
            except GatewayApiError:
                raise GatewayApiError(
                    "Cannot reach gateway and no cached policy — failing closed (DENY)"
                )

        url = f"{self.getProxyBaseUrl(provider)}/{path}"
        base_headers = {**self._gatewayKeyHeaders(), **(headers or {})}
        identity = self._identity or {}
        reqHeaders = merge_proxy_identity_headers(
            base_headers,
            workload_id=str(identity.get("workload_id") or identity.get("workloadId") or ""),
            lease_id=identity.get("lease_id") or identity.get("leaseId"),
            attestation=(
                identity.get("attestation")
                if isinstance(identity.get("attestation"), Mapping)
                else None
            ),
            nonce=identity.get("nonce"),
            scope=identity.get("scope"),
            agent_id=identity.get("agent_id") or identity.get("agentId"),
            run_id=identity.get("run_id") or identity.get("runId"),
            trace_id=identity.get("trace_id") or identity.get("traceId"),
        )
        # Credential-bound proof — when the identity carries an enrolled
        # DpopKey, sign a fresh proof bound to this method/URL/gateway
        # credential/lease. A caller-supplied DPoP header always wins.
        dpop_key = identity.get("dpop_key")
        if dpop_key is not None and not any(
            str(h).lower() == "dpop" for h in reqHeaders
        ):
            from ..dpop import DpopKey, create_dpop_proof

            if not isinstance(dpop_key, DpopKey):
                raise GatewayApiError(
                    "identity['dpop_key'] must be a cloy.dpop.DpopKey instance", 422
                )
            lowered = {str(k).lower(): str(v) for k, v in reqHeaders.items()}
            gateway_token = lowered.get("cloy-gateway-key", "")
            if not gateway_token:
                auth = lowered.get("authorization", "")
                if auth.lower().startswith("bearer "):
                    gateway_token = auth[7:]
            reqHeaders["DPoP"] = create_dpop_proof(
                dpop_key,
                method=method,
                url=url,
                gateway_token=gateway_token,
                workload_id=str(
                    identity.get("workload_id") or identity.get("workloadId") or ""
                ),
                lease_id=str(identity.get("lease_id") or identity.get("leaseId") or ""),
            )
        client = self._getHttpClient()
        try:
            resp = await client.request(
                method=method.upper(),
                url=url,
                json=body if method.upper() != "GET" else None,
                headers=reqHeaders,
            )
            return resp
        except httpx.HTTPError as exc:
            logger.error("ClientGateway.proxyRequest failed: %s", exc)
            raise GatewayApiError(f"Proxy request failed: {exc}") from exc

    def _getSpool(self) -> Optional[_GatewayEventSpool]:
        """Lazily open the durable event spool; None when disabled/broken."""
        if self._spool is not None or self._spoolUnavailable:
            return self._spool
        path = _resolveGatewaySpoolPath()
        if not path:
            self._spoolUnavailable = True
            return None
        try:
            self._spool = _GatewayEventSpool(path)
        except (OSError, sqlite3.Error, ValueError) as exc:
            logger.warning("ClientGateway event spool unavailable: %s", exc)
            self._spoolUnavailable = True
        return self._spool

    def _spoolInsert(self, event: Dict[str, Any]) -> Optional[int]:
        """Persist *event* to the spool; return its rowid or None on failure."""
        spool = self._getSpool()
        if spool is None:
            return None
        try:
            return spool.append(event)
        except (OSError, sqlite3.Error, ValueError, TypeError) as exc:
            logger.warning("ClientGateway spool insert failed: %s", exc)
            return None

    def _spoolDelete(self, ids: List[Optional[int]]) -> None:
        """Delete acked spool rows (best-effort; never raises)."""
        real_ids = [rowId for rowId in ids if rowId is not None]
        spool = self._getSpool() if real_ids else None
        if spool is None:
            return
        try:
            spool.deleteIds(real_ids)
        except (OSError, sqlite3.Error) as exc:
            logger.warning("ClientGateway spool delete failed: %s", exc)

    def _refillBatchFromSpool(self) -> None:
        """Top up the in-memory queue with durable spool rows.

        Pulled events drop their stale ``session_id`` so ``uploadEvents``
        re-enrichment binds the current session.
        """
        spool = self._getSpool()
        if spool is None:
            return
        capacity = _MAX_QUEUED_EVENTS - len(self._eventBatch)
        if capacity <= 0:
            return
        known = {rowId for rowId in self._eventBatchIds if rowId is not None}
        try:
            rows = spool.readBatch(capacity, excludeIds=known)
        except (OSError, sqlite3.Error) as exc:
            logger.warning("ClientGateway spool read failed: %s", exc)
            return
        for rowId, event in rows:
            event.pop("session_id", None)
            self._eventBatch.append(event)
            self._eventBatchIds.append(rowId)

    def _ensureSpoolLoaded(self) -> None:
        """Load persisted spool rows into the in-memory queue once."""
        if self._spoolLoaded:
            return
        self._spoolLoaded = True
        try:
            self._refillBatchFromSpool()
        except Exception as exc:  # defensive — spool must never break queueing
            logger.debug("ClientGateway spool load skipped: %s", exc)

    def queueEvent(self, event: Dict[str, Any]) -> None:
        """Queue an event for batch upload. Urgent on BLOCK/WARN/REDACT.

        Args:
            event: Client event payload dict.
        """
        self._ensureSpoolLoaded()
        enriched = enrich_client_event(event, self._sessionId)
        rowid = self._spoolInsert(enriched)
        self._eventBatch.append(enriched)
        self._eventBatchIds.append(rowid)
        if len(self._eventBatch) > _MAX_QUEUED_EVENTS:
            overflow = len(self._eventBatch) - _MAX_QUEUED_EVENTS
            # Memory trim only — spool rows stay durable so overflowed events
            # still upload on a later flush instead of being lost.
            del self._eventBatch[:overflow]
            del self._eventBatchIds[:overflow]
        decision = str(enriched.get("decision", "")).lower()
        if decision in ("block", "warn", "redact"):
            logger.debug(
                "ClientGateway.queueEvent — urgent DLP verdict queued, flush recommended"
            )

    async def flushEvents(self) -> Dict[str, Any]:
        """Flush queued events to the gateway.

        On transient failures (transport error, timeout, throttle, 5xx) the
        batch is re-queued at the front of the bounded queue so offline
        telemetry is not lost; permanent rejections (401/403/404/422)
        propagate to the caller without re-queueing. Durable spool rows are
        deleted only after a successful upload ack.

        Returns:
            Response dict with accepted and emitted counts.
        """
        self._ensureSpoolLoaded()
        if not self._eventBatch:
            return {"accepted": 0, "emitted": 0}
        batch = self._eventBatch[:_EVENT_BATCH_SIZE]
        if len(self._eventBatchIds) >= len(batch):
            batchIds = self._eventBatchIds[: len(batch)]
        else:
            batchIds = (self._eventBatchIds + [None] * len(batch))[: len(batch)]
        rest = self._eventBatch[_EVENT_BATCH_SIZE:]
        restIds = self._eventBatchIds[_EVENT_BATCH_SIZE:]
        # Pop first — a permanent rejection drops the batch, a transient one
        # re-queues it below (nothing is silently kept twice).
        self._eventBatch = rest
        self._eventBatchIds = restIds
        try:
            result = await self.uploadEvents(batch)
        except GatewayApiError as exc:
            status = int(getattr(exc, "status_code", 0) or 0)
            if status in _RETRYABLE_UPLOAD_STATUS or status >= 500:
                self._eventBatch = (batch + self._eventBatch)[:_MAX_QUEUED_EVENTS]
                self._eventBatchIds = (batchIds + self._eventBatchIds)[
                    :_MAX_QUEUED_EVENTS
                ]
                logger.warning(
                    "ClientGateway.flushEvents — %d events re-queued (status=%s)",
                    len(batch),
                    status,
                )
            else:
                # Permanent rejection — drop the spool rows too so a poison
                # batch cannot resurrect on the next process start.
                self._spoolDelete(batchIds)
            raise
        self._spoolDelete(batchIds)
        self._refillBatchFromSpool()
        self._lastFlush = time.monotonic()
        return result

    async def maybeFlushEvents(self) -> None:
        """Flush events if batch size or interval threshold is reached."""
        self._ensureSpoolLoaded()
        shouldFlush = (
            len(self._eventBatch) >= _EVENT_BATCH_SIZE
            or (time.monotonic() - self._lastFlush) > _EVENT_FLUSH_INTERVAL
        )
        if shouldFlush and self._eventBatch:
            await self.flushEvents()

    async def _heartbeatLoop(self, interval: float) -> None:
        """Background heartbeat/policy-sync/flush loop (best-effort ticks)."""
        stopEvent = self._heartbeatStop
        assert stopEvent is not None
        while not stopEvent.is_set():
            try:
                await asyncio.wait_for(stopEvent.wait(), timeout=interval)
                break  # stop signalled while waiting
            except asyncio.TimeoutError:
                pass
            try:
                await self.heartbeat()
                # Keep the policy cache fresh so fail-closed evaluation has
                # current modes; a stale cache degrades to the offline rule.
                await self.getPolicy()
                await self.maybeFlushEvents()
            except asyncio.CancelledError:
                raise
            except GatewayApiError as exc:
                logger.debug("ClientGateway heartbeat tick failed: %s", exc)
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("ClientGateway heartbeat tick error: %s", exc)

    async def startHeartbeat(self, intervalSeconds: Optional[float] = None) -> bool:
        """Start the background heartbeat/policy-sync/flush loop.

        Args:
            intervalSeconds: Tick interval; defaults to half the policy TTL
                (bounded to [5, 3600] seconds).

        Returns:
            True when a new loop started, False when one is already running.

        Raises:
            GatewayApiError: 422 when no session is registered yet.
        """
        if self._heartbeatTask is not None and not self._heartbeatTask.done():
            return False
        if not self._sessionId:
            raise GatewayApiError("No active session — call register() first", 422)
        interval = float(intervalSeconds or (self._policyTtl / 2.0))
        interval = min(max(interval, _HEARTBEAT_MIN_INTERVAL), _HEARTBEAT_MAX_INTERVAL)
        self._heartbeatStop = asyncio.Event()
        self._heartbeatTask = asyncio.ensure_future(self._heartbeatLoop(interval))
        logger.debug("ClientGateway heartbeat loop started (interval=%.0fs)", interval)
        return True

    async def stopHeartbeat(self) -> None:
        """Stop the background heartbeat loop (idempotent)."""
        stopEvent = self._heartbeatStop
        task = self._heartbeatTask
        self._heartbeatTask = None
        self._heartbeatStop = None
        if stopEvent is not None:
            stopEvent.set()
        if task is None or task.done():
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug("ClientGateway heartbeat stop error: %s", exc)

    async def close(self) -> None:
        """Stop the heartbeat loop, flush pending events, close the client."""
        await self.stopHeartbeat()
        self._ensureSpoolLoaded()
        if self._eventBatch:
            try:
                await self.flushEvents()
            except Exception as exc:
                logger.warning("ClientGateway.close — flush failed: %s", exc)
        if self._client and not self._client.is_closed:
            await self._client.aclose()
        if self._spool is not None:
            try:
                self._spool.close()
            except (OSError, sqlite3.Error) as exc:
                logger.debug("ClientGateway spool close failed: %s", exc)
            self._spool = None
