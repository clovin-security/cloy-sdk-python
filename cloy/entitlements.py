"""cloy/entitlements.py — modular entitlement helpers for SDK / sensor clients.

Sellable modules surfaced to callers (never invent prices):
  - gateway
  - genai_session_dlp  (browser/client session DLP enforce)
  - rasp               (backend flag may be asvm_rasp)

``entitled:false`` on gateway client responses means genai_session_dlp is
monitor-only — not a hard failure. HTTP 403 with flag_key / "not enabled"
messages name the missing module without echoing secrets or tenant_id.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Optional, Tuple

EntitlementModule = str  # "gateway" | "genai_session_dlp" | "rasp"

ENTITLEMENT_MODULES: Tuple[str, ...] = ("gateway", "genai_session_dlp", "rasp")

_FLAG_TO_MODULE = {
    "gateway": "gateway",
    "genai_session_dlp": "genai_session_dlp",
    "capability_genai_session_dlp": "genai_session_dlp",
    "rasp": "rasp",
    "asvm_rasp": "rasp",
}

_SECRETISH = re.compile(
    r"(bearer\s+[a-z0-9._\-+=/]+|api[_-]?key|token|password|secret|authorization)",
    re.IGNORECASE,
)
_TENANT_ID = re.compile(r"tenant[_-]?id[=:\s]+[a-z0-9\-]+", re.IGNORECASE)


def normalize_entitlement_module(raw: Any) -> Optional[str]:
    """Normalize a backend flag key or free-text error into a sellable module."""
    if raw is None:
        return None
    text = str(raw).strip().lower()
    if not text:
        return None
    if text in _FLAG_TO_MODULE:
        return _FLAG_TO_MODULE[text]
    if "genai_session_dlp" in text or "session dlp" in text:
        return "genai_session_dlp"
    if re.search(r"\brasp\b", text) or "asvm_rasp" in text:
        return "rasp"
    if "gateway" in text:
        return "gateway"
    return None


def sanitize_entitlement_detail(body: Any) -> str:
    """Pull a safe, short detail string without secrets / tenant ids."""
    if body is None:
        return ""
    if isinstance(body, str):
        return _clip_safe(body)
    if not isinstance(body, Mapping):
        return ""
    detail = body.get("detail")
    if isinstance(detail, str):
        return _clip_safe(detail)
    if isinstance(detail, Mapping):
        msg = detail.get("message") or detail.get("error") or detail.get("flag_key") or detail.get("disabled_flag") or ""
        return _clip_safe(str(msg))
    if body.get("error") is not None:
        return _clip_safe(str(body.get("error")))
    if body.get("message") is not None:
        return _clip_safe(str(body.get("message")))
    return ""


def extract_missing_module(body: Any) -> Optional[str]:
    """Detect which sellable module a 403 / error body is denying."""
    if body is None:
        return None
    if isinstance(body, str):
        return normalize_entitlement_module(body)
    if not isinstance(body, Mapping):
        return None
    detail = body.get("detail")
    if isinstance(detail, Mapping):
        found = (
            normalize_entitlement_module(detail.get("flag_key"))
            or normalize_entitlement_module(detail.get("disabled_flag"))
            or normalize_entitlement_module(detail.get("message"))
            or normalize_entitlement_module(detail.get("error"))
        )
        if found:
            return found
    if isinstance(detail, str):
        found = normalize_entitlement_module(detail)
        if found:
            return found
    return (
        normalize_entitlement_module(body.get("flag_key"))
        or normalize_entitlement_module(body.get("disabled_flag"))
        or normalize_entitlement_module(body.get("error"))
        or normalize_entitlement_module(body.get("message"))
    )


def format_missing_module_message(module: str, action: str = "request") -> str:
    """Human-readable denial for logs / thrown errors (no secrets)."""
    return f"Missing module: {module} — {action} denied (fail-closed)"


def format_monitor_only_message() -> str:
    """Monitor-only notice when genai_session_dlp entitled is false/absent."""
    return "Missing module: genai_session_dlp — entitled=false, monitor-only"


def format_entitlement_http_error(
    status: int,
    action: str,
    body: Any,
    status_hints: Optional[Mapping[int, str]] = None,
) -> Tuple[str, Optional[str]]:
    """Build a user-facing error line that names the module when known.

    Returns:
        (message, missing_module_or_none)
    """
    hints = status_hints or {}
    missing = extract_missing_module(body)
    hint = hints.get(status) or f"{action} failed ({status})"
    detail = sanitize_entitlement_detail(body)
    if missing:
        base = format_missing_module_message(missing, action)
        return (f"{base}: {detail}" if detail else base, missing)
    return (f"{hint}: {detail}" if detail else hint, None)


def _clip_safe(value: str) -> str:
    text = re.sub(r"\s+", " ", value).strip()
    text = _SECRETISH.sub("[redacted]", text)
    text = _TENANT_ID.sub("tenant_id=[redacted]", text)
    return text[:240]
