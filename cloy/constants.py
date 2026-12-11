"""
Shared SDK constants — version, defaults, and HTTP retry policy.

Single source of truth for values duplicated across ``cloy`` client modules.
Import from here instead of hardcoding version strings or retry numbers.

Constants:
    SDK_VERSION: Package version string (must match ``pyproject.toml``).
    USER_AGENT: ``User-Agent`` header value for all HTTP clients.
    DEFAULT_BASE_URL: Production API host.
    DEFAULT_TIMEOUT: Default httpx timeout in seconds.
    POLL_INTERVAL / POLL_INTERVAL_MIN / POLL_INTERVAL_MAX: Pipeline wait polling.
    MAX_POLL_SECONDS: Client-side max wait for ``run_and_wait``.
    RETRY_STATUSES / MAX_RETRIES / RETRY_BASE_DELAY: Transient HTTP retry policy.
    IDEMPOTENT_METHODS: Methods that receive an auto ``Idempotency-Key``.
"""

from __future__ import annotations

SDK_VERSION = "2.0.2"
SDK_NAME = "cloy-sdk-python"
USER_AGENT = f"{SDK_NAME}/{SDK_VERSION}"

# Sent on every request so the backend can attribute traffic and signal upgrades.
SDK_VERSION_HEADER = "X-Cloy-SDK-Version"
SDK_NAME_HEADER = "X-Cloy-SDK-Name"
SDK_HEADERS: dict[str, str] = {
    "User-Agent": USER_AGENT,
    SDK_NAME_HEADER: SDK_NAME,
    SDK_VERSION_HEADER: SDK_VERSION,
}

DEFAULT_BASE_URL = "https://api.clovinsec.com"
DEFAULT_TIMEOUT = 30.0

POLL_INTERVAL = 5.0
POLL_INTERVAL_MIN = 1.0
POLL_INTERVAL_MAX = 5.0
MAX_POLL_SECONDS = 1800

# Only 429 and 503 are retried (rejected before processing), and only for
# idempotent calls (see RETRYABLE_METHODS) or calls carrying a caller-supplied
# Idempotency-Key.
RETRY_STATUSES = frozenset({429, 503})
RETRYABLE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
RETRY_MAX_DELAY = 60.0
RETRY_AFTER_MAX = 120.0
MAX_RETRIES = 3
RETRY_BASE_DELAY = 1.0
IDEMPOTENT_METHODS = frozenset({"POST", "PUT", "PATCH"})
