"""SDK DLP full-scan coverage (round 10).

The scan window is now a chunk size, not a coverage bound: the whole input is
scanned in overlapping windows up to a hard cap, and anything beyond the cap
is reported via ``unscanned_tail_chars`` — the redact-and-let-through downgrade
must never be claimed while part of the input went unscanned, and
``redacted_text`` is omitted entirely for those payloads (the flag already
tells the caller the tail is unverified; partially-redacted text invites
keying off redacted_text alone).

MUST refs: §16.1 tests mirror backend module tree · §12.2 secrets never logged
"""
from __future__ import annotations

import pytest

pytestmark = [pytest.mark.unit]

_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"


def _scan(text: str):
    from cloy.gateway.clientGateway import _scan_dlp_text

    return _scan_dlp_text(text)


class TestFullScan:
    def test_secret_past_20k_is_redacted(self) -> None:
        padding = "x" * 25000
        text = padding + " " + _AWS_KEY
        findings, redacted, unscanned = _scan(text)

        assert unscanned == 0
        assert any(f["subtype"] for f in findings)
        assert _AWS_KEY not in redacted
        assert "[REDACTED:" in redacted
        assert len(redacted) >= len(text) - len(_AWS_KEY)

    def test_boundary_spanning_secret_caught_once(self) -> None:
        # Place the secret across the 20k window boundary, with word
        # boundaries on both sides (the pattern anchors on \b).
        text = "y" * 19997 + " " + _AWS_KEY + " " + "z" * 500
        findings, redacted, unscanned = _scan(text)

        assert unscanned == 0
        assert _AWS_KEY not in redacted
        # Exactly one redaction for that span — adjacent windows must not
        # double-report or double-replace it.
        assert redacted.count("[REDACTED:") == 1

    def test_clean_text_round_trips(self) -> None:
        text = "hello world " * 3000  # > 20k, no secrets
        findings, redacted, unscanned = _scan(text)

        assert findings == []
        assert redacted == text
        assert unscanned == 0

    def test_hard_cap_flags_unscanned_tail(self) -> None:
        from cloy.gateway.clientGateway import _DLP_SCAN_HARD_MAX_CHARS

        text = "a" * (_DLP_SCAN_HARD_MAX_CHARS + 1000)
        _findings, redacted, unscanned = _scan(text)

        assert unscanned == 1000
        assert len(redacted) == _DLP_SCAN_HARD_MAX_CHARS + 1000


class TestRedactDowngradeGuard:
    async def _monitorGateway(self):
        import time

        from cloy.gateway.clientGateway import ClientGateway

        gw = ClientGateway(base_url="https://api.example.test", token="jwt-user")
        gw._policyCache = {
            "policies": [
                {"type": "input", "mode": "monitor", "enabled": True, "scope": "all"}
            ],
            "version": "1",
            "ttl_seconds": 300,
        }
        gw._policyCachedAt = time.monotonic()
        return gw

    async def test_unscanned_tail_blocks_redact_downgrade(self) -> None:
        """Secret inside the cap, tail beyond it: warn, no redacted_text."""
        gw = await self._monitorGateway()
        payload = "a" * 300_000 + " " + _AWS_KEY + " " + "b" * 100_000
        result = await gw.scanPrompt(payload)

        assert result["decision"] == "warn"
        assert result.get("unscanned_tail_chars", 0) > 0
        # The tail is unverified — partially-redacted text must not ship,
        # so callers cannot key off redacted_text alone.
        assert "redacted_text" not in result

    async def test_fully_scanned_warn_still_carries_redacted_text(self) -> None:
        """Secret entirely inside the cap: monitor mode downgrades to redact
        and redacted_text is present (nothing went unscanned)."""
        gw = await self._monitorGateway()
        payload = "prefix " + _AWS_KEY + " suffix"
        result = await gw.scanPrompt(payload)

        assert result["decision"] == "redact"
        assert "unscanned_tail_chars" not in result
        assert "[REDACTED:" in result["redacted_text"]
        assert _AWS_KEY not in result["redacted_text"]

    async def test_secret_entirely_beyond_cap_never_clean_allow(self) -> None:
        """A prompt whose secret sits past the hard cap must not report a
        clean allow — it surfaces as warn with the unscanned-tail flag."""
        gw = await self._monitorGateway()
        payload = "a" * 500_000 + " " + _AWS_KEY
        result = await gw.scanPrompt(payload)

        assert result["decision"] != "allow"
        assert result["decision"] != "redact"
        assert result.get("unscanned_tail_chars", 0) > 0
