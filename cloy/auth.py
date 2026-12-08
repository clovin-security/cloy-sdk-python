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


def assert_rest_credential(api_key: str | None = None, bearer_token: str | None = None) -> None:
    """Refuse a credential type REST routes never accept.

    Args:
        api_key: Value passed as the API key.
        bearer_token: Value passed as the bearer token.

    Raises:
        ValueError: For an MCP token (``cloy_mcp_*``) or an extension token (``cloy_ext_*``).
    """
    for value in ((api_key or "").strip(), (bearer_token or "").strip()):
        if is_mcp_token(value):
            raise ValueError(
                "A cloy_mcp_* token works only with McpProtocolClient; use a user JWT or a platform API key"
            )
        if is_extension_token(value):
            raise ValueError(
                "A cloy_ext_* extension token works only on the extension WebSocket; use a user JWT or a platform API key"
            )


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

    if bearer and not is_pipeline_api_key(bearer):
        return {"Authorization": f"Bearer {bearer}"}

    pipeline_key = key or (bearer if is_pipeline_api_key(bearer) else "")
    if pipeline_key:
        return {"X-Cloy-Api-Key": pipeline_key}

    if bearer:
        return {"Authorization": f"Bearer {bearer}"}

    raise ValueError("api_key or bearer_token is required")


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
    if not is_mcp_token(mcp_token):
        raise ValueError("McpProtocolClient requires a cloy_mcp_* token")
    return {"Authorization": f"Bearer {mcp_token}"}
