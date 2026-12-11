"""
Cloy SDK Exception Classes

Defines all custom exception types raised by the cloy-sdk clients.
Each exception carries a status code and optional response body for
programmatic error handling. Backend error codes are mapped to typed
subclasses for common pipeline authorization and limit failures.

Usage:
    from cloy import CloyApiError, SubscriptionRequiredError
    try:
        client.run_and_wait(...)
    except SubscriptionRequiredError:
        ...

Note:
    All exceptions are designed to be chained from their originating
    httpx error for full traceback context.
"""

from __future__ import annotations

from typing import Any, Optional

from .redaction import redact_secrets


def _extract_error_code(response: Any) -> Optional[str]:
    """Extract a backend error code from an API response body."""
    if not isinstance(response, dict):
        return None
    detail = response.get("detail")
    if isinstance(detail, dict):
        code = detail.get("code")
        return str(code) if code else None
    code = response.get("code")
    return str(code) if code else None


class CloyApiError(Exception):
    """Raised when the Cloy Pipeline API returns an error response.

    Args:
        message: Human-readable error description.
        status_code: HTTP status code (0 if network error).
        response: Optional parsed response body for context.
        code: Optional backend error code (e.g. ``PIPELINE_LIMIT_EXCEEDED``).

    Example:
        >>> raise CloyApiError("Not found", 404, {"detail": "Run not found"})
    """

    def __init__(
        self,
        message: str,
        status_code: int = 0,
        response: Any = None,
        code: Optional[str] = None,
    ) -> None:
        message = redact_secrets(message)
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.response = response
        self.code = code or _extract_error_code(response)

    def __str__(self) -> str:
        if self.code:
            return f"[{self.status_code}] {self.code}: {self.message}"
        return f"[{self.status_code}] {self.message}"

    def __repr__(self) -> str:
        return f"CloyApiError(status_code={self.status_code}, code={self.code!r}, message={self.message!r})"

    @classmethod
    def from_response(cls, message: str, status_code: int, response: Any = None) -> "CloyApiError":
        """Create the most specific ``CloyApiError`` subclass for a response.

        Args:
            message: Human-readable error description.
            status_code: HTTP status code.
            response: Parsed response body.

        Returns:
            Typed subclass when the backend code is recognized, else ``CloyApiError``.
        """
        code = _extract_error_code(response)
        mapping: dict[str, type[CloyApiError]] = {
            "PIPELINE_LIMIT_EXCEEDED": PipelineLimitExceededError,
            "SUBSCRIPTION_REQUIRED": SubscriptionRequiredError,
            "INSUFFICIENT_PERMISSIONS": InsufficientPermissionsError,
        }
        exc_cls = mapping.get(code or "", cls)
        return exc_cls(message, status_code, response, code=code)


class PipelineLimitExceededError(CloyApiError):
    """Raised when a tenant exceeds pipeline usage limits."""


class SubscriptionRequiredError(CloyApiError):
    """Raised when the current subscription tier does not include the feature."""


class InsufficientPermissionsError(CloyApiError):
    """Raised when the caller lacks required permissions for an action."""


class ExtensionsApiError(Exception):
    """Raised when the Cloy Extension Platform API returns an error response.

    Args:
        message: Human-readable error description.
        status_code: HTTP status code (0 if network error).
        response: Optional parsed response body for context.
    """

    def __init__(self, message: str, status_code: int = 0, response: Any = None) -> None:
        message = redact_secrets(message)
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.response = response

    def __str__(self) -> str:
        return f"[{self.status_code}] {self.message}"

    def __repr__(self) -> str:
        return f"ExtensionsApiError(status_code={self.status_code}, message={self.message!r})"


class VpnApiError(Exception):
    """Raised when the Cloy VPN API returns an error response.

    Args:
        message: Human-readable error description.
        status_code: HTTP status code (0 if network error).
        response: Optional parsed response body for context.
    """

    def __init__(self, message: str, status_code: int = 0, response: Any = None) -> None:
        message = redact_secrets(message)
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.response = response

    def __str__(self) -> str:
        return f"[{self.status_code}] {self.message}"

    def __repr__(self) -> str:
        return f"VpnApiError(status_code={self.status_code}, message={self.message!r})"


class ProxyError(Exception):
    """Raised when the Cloy ProxyClient encounters an error.

    Args:
        message: Human-readable error description.
    """

    def __init__(self, message: str) -> None:
        message = redact_secrets(message)
        super().__init__(message)
        self.message = message

    def __str__(self) -> str:
        return self.message

    def __repr__(self) -> str:
        return f"ProxyError(message={self.message!r})"


class CloyNotSupportedError(NotImplementedError):
    """The SDK method has no API-key route on the platform (the matching route exists only for signed-in dashboard sessions, or not at all)."""


class CloyAuthError(ValueError):
    """The supplied credential is missing, malformed or the wrong family.

    Subclasses ``ValueError`` so existing handlers keep working. The message
    never contains the credential value.
    """


class CloySdkWarning(UserWarning):
    """Backend deprecation / sunset / upgrade signal (never raised, only warned)."""
