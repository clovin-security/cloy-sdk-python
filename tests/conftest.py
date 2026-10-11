"""Shared fixtures — isolate the durable event spool per test."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolateGatewaySpool(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point the gateway event spool at a per-test file under tmp_path."""
    monkeypatch.setenv("CLOY_GATEWAY_SPOOL_PATH", str(tmp_path / "gateway-spool.db"))
