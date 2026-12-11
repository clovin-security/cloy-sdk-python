"""
Authentication Header Builders

Provides helper functions to construct the correct HTTP authentication
headers for cloy-sdk clients. Supports pipeline API keys issued by the
platform (``cloy_live_*`` / ``cloy_test_*``), legacy ``cloy_sk_*`` keys,
and bearer tokens for different API endpoints.

Usage:
    from cloy.auth import build_auth_headers
    headers = build_auth_headers(api_key="cloy_live_...")

Note:
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

from typing import Callable, Generator

import httpx

from .exceptions import CloyAuthError
from .redaction import redact_secrets

# Platform secret keys: cloy_live_* / cloy_test_* (apiKeyService.generateApiKey).
# Legacy SDK docs used cloy_sk_*; keep accepting those for older keys.
_PIPELINE_KEY_PREFIXES = (
    "cloy_live_",
    "cloy_test_",
    "cloy_sk_",
    "cloy_pub_live_",
    "cloy_pub_test_",
)


def is_pipeline_api_key(token: str) -> bool:
    """Check whether a token is a cloy pipeline API key.

    Accepts platform keys (``cloy_live_*``, ``cloy_test_*``), public keys
    (``cloy_pub_*``), and legacy ``cloy_sk_*`` keys. Rejects MCP / extension
    tokens.

    Args:
        token: The token string to check.

    Returns:
        True if the token is a pipeline API key format.
    """
    if not token or len(token) < 12:
        return False
    if token.startswith(("cloy_mcp_", "cloy_ext_")):
        return False
    return token.startswith(_PIPELINE_KEY_PREFIXES)


def is_mcp_token(token: str) -> bool:
    """Check whether a token is an MCP protocol token (``cloy_mcp_*``).

    Args:
        token: The token string to check.

    Returns:
        True if the token starts with ``cloy_mcp_``.
    """
    return token.startswith("cloy_mcp_")


def is_extension_token(token: str) -> bool:
    """Check whether a token is a browser extension token (``cloy_ext_*``).

    Args:
        token: The token string to check.

    Returns:
        True if the token starts with ``cloy_ext_``.

    Example:
        >>> is_extension_token("cloy_ext_abc123")
        True
    """
    return token.startswith("cloy_ext_")


def _check_shape(value: str, label: str) -> None:
    """Reject values that could corrupt a header (whitespace / control chars)."""
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise CloyAuthError(f"{label} must not contain whitespace or control characters")


def classify_credential(token: str) -> str:
    """Return the credential family: ``live``, ``test``, ``mcp``, ``ext``,
    ``legacy`` (``cloy_sk_*`` / ``cloy_pub_*``) or ``bearer`` (OAuth / session JWT).
    """
    token = (token or "").strip()
    if token.startswith("cloy_live_"):
        return "live"
    if token.startswith("cloy_test_"):
        return "test"
    if token.startswith("cloy_mcp_"):
        return "mcp"
    if token.startswith("cloy_ext_"):
        return "ext"
    if token.startswith(_PIPELINE_KEY_PREFIXES):
        return "legacy"
    return "bearer"


def validate_api_key(api_key: str) -> str:
    """Validate a platform API key client-side and return it stripped.

    Raises:
        CloyAuthError: Empty, malformed, too short, or the wrong family. The
            message never includes the key.
    """
    key = (api_key or "").strip()
    if not key:
        raise CloyAuthError("API key is empty")
    family = classify_credential(key)
    if family == "mcp":
        raise CloyAuthError(
            "A cloy_mcp_* token works only with McpProtocolClient; use a user JWT or a platform API key"
        )
    if family == "ext":
        raise CloyAuthError(
            "A cloy_ext_* extension token works only on the extension WebSocket; "
            "use a user JWT or a platform API key"
        )
    _check_shape(key, "API key")
    if family == "bearer" or len(key) < 12 or key.endswith("_"):
        raise CloyAuthError(
            "Invalid Cloy API key: must start with cloy_live_ or cloy_test_ and be at least 12 characters"
        )
    return key


def validate_bearer_token(token: str) -> str:
    """Validate an OAuth / session bearer token (or a pipeline key passed as one)."""
    value = (token or "").strip()
    if not value:
        raise CloyAuthError("Bearer token is empty")
    family = classify_credential(value)
    if family in ("mcp", "ext"):
        validate_api_key(value)  # raises the family-specific message
    _check_shape(value, "Bearer token")
    return value


def validate_mcp_token(token: str) -> str:
    """Validate a ``cloy_mcp_*`` protocol token."""
    value = (token or "").strip()
    if not value.startswith("cloy_mcp_") or len(value) <= len("cloy_mcp_"):
        raise CloyAuthError("McpProtocolClient requires a cloy_mcp_* token")
    _check_shape(value, "MCP token")
    return value


def assert_rest_credential(api_key: str | None = None, bearer_token: str | None = None) -> None:
    """Refuse a credential type REST routes never accept.

    Args:
        api_key: Value passed as the API key.
        bearer_token: Value passed as the bearer token.

    Raises:
        CloyAuthError: (a ``ValueError``) For an MCP token or an extension token.
    """
    for value in ((api_key or "").strip(), (bearer_token or "").strip()):
        if value and classify_credential(value) in ("mcp", "ext"):
            validate_api_key(value)


def build_auth_headers(
    *,
    api_key: str | None = None,
    bearer_token: str | None = None,
) -> dict[str, str]:
    """Build HTTP headers for pipeline / integration API calls.

    Determines the correct auth header based on token type:
    - Pipeline keys (``cloy_live_*``, ``cloy_test_*``, ``cloy_sk_*``, …)
      use ``X-Cloy-Api-Key``
    - JWTs and other bearer tokens use ``Authorization: Bearer ...``

    Args:
        api_key: A pipeline API key.
        bearer_token: A JWT or other bearer token.

    Returns:
        dict with the appropriate authentication header.

    Raises:
        ValueError: If neither api_key nor bearer_token is provided, or one is an MCP / extension token.
    """
    assert_rest_credential(api_key, bearer_token)
    key = (api_key or "").strip()
    bearer = (bearer_token or "").strip()
    if key:
        validate_api_key(key)
    if bearer:
        validate_bearer_token(bearer)

    if bearer and not is_pipeline_api_key(bearer):
        return {"Authorization": f"Bearer {bearer}"}

    pipeline_key = key or (bearer if is_pipeline_api_key(bearer) else "")
    if pipeline_key:
        return {"X-Cloy-Api-Key": pipeline_key}

    if bearer:
        return {"Authorization": f"Bearer {bearer}"}

    raise CloyAuthError("api_key or bearer_token is required")


def build_mcp_auth_headers(mcp_token: str) -> dict[str, str]:
    """Build authentication headers for MCP protocol endpoints.

    Requires a ``cloy_mcp_*`` token from Organization Settings.
    Canonical Python name (JS ``@cloy/sdk`` uses ``resolveMcpAuthHeaders``).

    Args:
        mcp_token: The MCP protocol token (``cloy_mcp_*``).

    Returns:
        dict with ``Authorization: Bearer <token>`` header.

    Raises:
        ValueError: If the token does not start with ``cloy_mcp_``.

    Example:
        >>> build_mcp_auth_headers("cloy_mcp_live_abc")
    """
    value = validate_mcp_token(mcp_token)
    return {"Authorization": f"Bearer {value}"}


class KeyProviderAuth(httpx.Auth):
    """``httpx.Auth`` that asks a callable for the credential on every request.

    Lets long-running processes rotate keys without rebuilding the client. The
    provider returns a platform API key or an OAuth / session bearer token.
    Works for both ``httpx.Client`` and ``httpx.AsyncClient``.
    """

    def __init__(self, provider: Callable[[], str]) -> None:
        if not callable(provider):
            raise CloyAuthError("key provider must be callable")
        self._provider = provider

    def __repr__(self) -> str:
        return "KeyProviderAuth(provider=<callable>)"

    def current_headers(self) -> dict[str, str]:
        """Resolve and validate the current credential into auth headers."""
        try:
            value = self._provider()
        except Exception as exc:
            raise CloyAuthError(
                f"key provider failed: {redact_secrets(type(exc).__name__)}"
            ) from None
        if not isinstance(value, str):
            raise CloyAuthError("key provider must return a string")
        return build_auth_headers(bearer_token=value)

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers.pop("X-Cloy-Api-Key", None)
        request.headers.pop("Authorization", None)
        request.headers.update(self.current_headers())
        yield request
