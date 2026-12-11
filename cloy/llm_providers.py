"""
LlmProvidersClient — Bring Your Own Key (BYOK) LLM Provider Management

Allows tenants to supply their own API keys for supported LLM providers,
which are used instead of the platform's default keys for all AI operations.
Keys are stored AES-256-GCM encrypted and never returned in plaintext.

Requires PRO tier.

Usage:
    from cloy import LlmProvidersClient, LlmProvidersApiError
    client = LlmProvidersClient(bearer_token="eyJ...")
    client.upsert_key("openai", "sk-...")
    client.test_key("openai")

Note:
    Base URL: /api/v1/integrations/llm-providers
    Auth:     Authorization: Bearer <token>
"""

from __future__ import annotations

import httpx
from typing import Any, Literal, Optional, Union, cast

from .auth import build_auth_headers
from .constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, SDK_HEADERS
from .http_utils import parse_response_json

# The named slugs aid completion; any slug the server's provider catalogue lists is accepted.
LlmProvider = Union[str, Literal[
    "openai",
    "anthropic",
    "gemini",
    "groq",
    "deepinfra",
    "cerebras",
    "openrouter",
    "aws_bedrock",
]]


class LlmProvidersApiError(Exception):
    """Raised when the LLM providers API returns an error response.

    Args:
        message: Human-readable error description.
        status_code: HTTP status code (0 if network/unknown error).
        body: Optional parsed response body for context.

    Example:
        >>> raise LlmProvidersApiError("Invalid API key", 400)
    """

    def __init__(self, message: str, status_code: int = 0, body: Any = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.body = body

    def __repr__(self) -> str:
        return f"LlmProvidersApiError({self.status_code}: {self})"


class LlmProvidersClient:
    """Sync client for the BYOK LLM providers API.

    Manages bring-your-own-key API credentials for supported LLM
    providers. Keys are encrypted at rest and never exposed in responses.

    Usage:
        client = LlmProvidersClient(bearer_token="ey...")
        client.upsert_key("openai", "sk-...")
        client.test_key("openai")
    """

    def __init__(
        self,
        bearer_token: str,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        """Initialize the LlmProvidersClient.

        Args:
            bearer_token: JWT bearer token for authentication.
            base_url: Base URL for the Cloy API. Defaults to
                ``https://api.clovinsec.com``.
            timeout: HTTP request timeout in seconds (default 30.0).

        Raises:
            ValueError: If bearer_token is not provided.
        """
        if not bearer_token:
            raise ValueError("bearer_token is required")
        self._token = bearer_token
        self._base = base_url.rstrip("/")
        self._timeout = timeout

    def set_token(self, token: str) -> None:
        """Update the bearer token used for API authentication.

        Args:
            token: New bearer token to use for subsequent requests.
        """
        self._token = token

    def _request(
        self,
        method: str,
        path: str,
        body: Optional[Any] = None,
        params: Optional[dict[str, str]] = None,
    ) -> Any:
        url = f"{self._base}/api/v1/integrations/llm-providers{path}"
        headers = {
            **build_auth_headers(bearer_token=self._token),
            "Content-Type": "application/json",
            **SDK_HEADERS,
        }
        with httpx.Client(timeout=self._timeout) as client:
            resp = client.request(
                method, url, json=body, params=params, headers=headers
            )
            data = parse_response_json(resp, error_factory=LlmProvidersApiError)
            if resp.is_error:
                msg = data.get("detail") or data.get("message") or resp.reason_phrase
                raise LlmProvidersApiError(msg, resp.status_code, data)
            return data.get("data", data)

    # =========================================================================
    # PROVIDERS
    # =========================================================================

    def list_supported(self) -> dict[str, Any]:
        """List all supported BYOK provider names and their capabilities.

        Returns:
            dict with key: providers (list[{id, name, models, requiredFields}])
        """
        return cast(dict[str, Any], self._request("GET", "/supported"))

    def list_keys(self) -> dict[str, Any]:
        """List all provider keys configured for the tenant (keys are masked).

        Returns:
            dict with key: providers (list of masked key records)
        """
        return cast(dict[str, Any], self._request("GET", ""))

    def upsert_key(
        self,
        provider: LlmProvider,
        api_key: str,
        model: Optional[str] = None,
    ) -> dict[str, Any]:
        """Add or update an API key for a provider.

        The key is encrypted immediately and never stored in plaintext.

        Args:
            provider: One of the supported provider identifiers.
            api_key: The provider API key (e.g. "sk-...").
            model: Optional default model override.

        Returns:
            dict with operation result.
        """
        body: dict[str, Any] = {"apiKey": api_key}
        if model:
            body["model"] = model
        return cast(dict[str, Any], self._request("POST", f"/{provider}", body))

    def delete_key(self, provider: LlmProvider) -> None:
        """Remove a provider key for the tenant.

        Args:
            provider: Provider identifier to remove.
        """
        self._request("DELETE", f"/{provider}")

    def test_key(self, provider: LlmProvider) -> dict[str, Any]:
        """Test a provider key by making a minimal API call.

        Args:
            provider: Provider identifier to test.

        Returns:
            dict with keys: success (bool), latencyMs, model, error
        """
        return cast(dict[str, Any], self._request("POST", f"/{provider}/test"))

    def toggle_key(self, provider: LlmProvider, enabled: bool) -> dict[str, Any]:
        """Enable or disable a provider key without deleting it.

        When disabled, the platform's default key is used instead.

        Args:
            provider: Provider identifier to toggle.
            enabled: Whether the key should be active.

        Returns:
            dict with operation result.
        """
        return cast(dict[str, Any], self._request("PATCH", f"/{provider}/toggle", {"enabled": enabled}))

    def get_usage_stats(self) -> dict[str, Any]:
        """Get aggregated BYOK usage statistics for the current billing period.

        Returns:
            dict with key: stats (list per provider with tokens, calls, cost)
        """
        return cast(dict[str, Any], self._request("GET", "/usage"))

    def get_usage_logs(
        self,
        provider: LlmProvider,
        limit: int = 50,
        since: Optional[str] = None,
    ) -> dict[str, Any]:
        """Get detailed usage logs for a specific provider.

        Useful for cost analysis and debugging.

        Args:
            provider: Provider identifier to get logs for.
            limit: Maximum number of log entries to return.
            since: ISO 8601 timestamp to filter logs after.

        Returns:
            dict with keys: logs (list), total (int)
        """
        params: dict[str, str] = {"limit": str(limit)}
        if since:
            params["since"] = since
        return cast(dict[str, Any], self._request("GET", f"/{provider}/usage-logs", params=params))
