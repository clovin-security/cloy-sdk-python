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

SDK_VERSION = "2.0.0"
USER_AGENT = f"cloy-sdk-python/{SDK_VERSION}"

DEFAULT_BASE_URL = "https://api.clovinsec.com"
DEFAULT_TIMEOUT = 30.0

POLL_INTERVAL = 5.0
POLL_INTERVAL_MIN = 1.0
POLL_INTERVAL_MAX = 5.0
MAX_POLL_SECONDS = 1800

RETRY_STATUSES = frozenset({429, 503, 502, 504})
MAX_RETRIES = 3
RETRY_BASE_DELAY = 1.0
IDEMPOTENT_METHODS = frozenset({"POST", "PUT", "PATCH"})
