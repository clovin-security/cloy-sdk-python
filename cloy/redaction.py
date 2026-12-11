"""
Secret redaction for messages, reprs and logs.

Credentials must never appear in exceptions, ``repr`` output or log lines.
``redact_secrets`` masks every Cloy key family and bearer/JWT-shaped value in
free text; ``mask_credential`` renders a safe fingerprint of one credential.
"""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_CLOY_KEY_RE = re.compile(r"cloy_(?:live|test|mcp|ext|sk|pub_live|pub_test)_[A-Za-z0-9_\-]+")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{8,}")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]*")
_HEADER_RE = re.compile(r"(?i)(x-cloy-api-key|authorization)(['\"]?\s*[:=]\s*['\"]?)[^\s'\",}]+")


def redact_secrets(text: str) -> str:
    """Return ``text`` with API keys, bearer tokens and JWTs masked."""
    if not text:
        return text
    out = _CLOY_KEY_RE.sub(REDACTED, text)
    out = _JWT_RE.sub(REDACTED, out)
    out = _BEARER_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", out)
    return _HEADER_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", out)


def mask_credential(value: str) -> str:
    """Safe label for a credential: family prefix only, never any key body."""
    if not value:
        return "<empty>"
    for prefix in ("cloy_live_", "cloy_test_", "cloy_mcp_", "cloy_ext_", "cloy_sk_",
                   "cloy_pub_live_", "cloy_pub_test_"):
        if value.startswith(prefix):
            return f"{prefix}{REDACTED}"
    return f"<bearer {REDACTED}>"
