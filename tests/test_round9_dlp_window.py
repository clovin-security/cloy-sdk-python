"""DLP scan window + overlap handling (round 9).

Covers:
    1. _scan_dlp_text — the 20k scan window is a scan bound only: the
       returned redacted text always covers the full input, so a >20k
       prompt is never silently truncated
    2. Overlapping matches from two patterns (JWT inside a Bearer header)
       are merged into one replacement — no mis-indexed corruption and no
       lost trailing text
    3. A clean >20k prompt round-trips unchanged
"""

from __future__ import annotations

from cloy.gateway.clientGateway import (
    _DLP_SCAN_MAX_CHARS,
    _scan_dlp_text,
)

# Matches the cloud_access_key pattern (AKIA/ASIA + 16 chars) — synthetic
# fixture value, not a real credential.
_SECRET = "AKIA" + "ABCDEFGHIJKLMNOP"


def test_clean_long_prompt_round_trips_unchanged() -> None:
    """A >20k prompt with no findings must come back byte-for-byte."""
    text = "x" * (_DLP_SCAN_MAX_CHARS + 5000)
    findings, redacted, _unscanned = _scan_dlp_text(text)
    assert findings == []
    assert redacted == text


def test_long_prompt_tail_preserved_beyond_scan_window() -> None:
    """A secret inside the window is redacted; the tail past 20k survives."""
    tail = "y" * 5000
    # Prefix sized so the secret sits fully inside the 20k scan window
    # while the tail extends past it.
    text = "x" * 19900 + " " + _SECRET + " " + tail
    assert len(text) > _DLP_SCAN_MAX_CHARS

    findings, redacted, _unscanned = _scan_dlp_text(text)

    assert any(f["subtype"] == "cloud_access_key" for f in findings)
    assert _SECRET not in redacted
    assert "[REDACTED:cloud_access_key]" in redacted
    # The unscanned tail is passed through untouched — the old code
    # truncated the output to the 20k scan window.
    assert redacted.endswith(tail)
    assert len(redacted) == (
        len(text)
        - len(_SECRET)
        + len("[REDACTED:cloud_access_key]")
    )


def test_overlapping_jwt_inside_bearer_merged_without_corruption() -> None:
    """JWT-inside-Bearer overlap: one merged replacement, trailing kept.

    The bearer_token span contains the jwt_token span; applying both
    replacements against the original indices used to drop the trailing
    text and mis-align the second replacement.
    """
    jwt = (
        "eyJhbGciOiJIUzI1NiJ9"
        ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        ".SflKxwRJSMeKKF2QT4fwpMeJf36OPfIpPQ"
    )
    text = f"Bearer {jwt} trailing"

    findings, redacted, _unscanned = _scan_dlp_text(text)

    subtypes = {f["subtype"] for f in findings}
    assert "bearer_token" in subtypes
    assert "jwt_token" in subtypes
    assert jwt not in redacted
    assert redacted == "[REDACTED:bearer_token] trailing"


def test_overlapping_spans_reported_but_redacted_once() -> None:
    """Both overlapping findings stay in the report; one span is replaced."""
    jwt = (
        "eyJhbGciOiJIUzI1NiJ9"
        ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        ".SflKxwRJSMeKKF2QT4fwpMeJf36OPfIpPQ"
    )
    text = f"Bearer {jwt} trailing"

    findings, redacted, _unscanned = _scan_dlp_text(text)

    assert len([f for f in findings if f["subtype"] == "bearer_token"]) == 1
    assert len([f for f in findings if f["subtype"] == "jwt_token"]) == 1
    assert redacted.count("[REDACTED:") == 1
