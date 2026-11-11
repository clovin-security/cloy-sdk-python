"""Durable gateway event spool tests — SQLite WAL persistence.

The autouse ``_isolateGatewaySpool`` fixture in ``conftest.py`` points
``CLOY_GATEWAY_SPOOL_PATH`` at a per-test tmp file.
"""

from __future__ import annotations

import os
import sqlite3
from unittest.mock import AsyncMock, MagicMock

import pytest

from cloy.gateway.clientGateway import (
    ClientGateway,
    GatewayApiError,
    _resolveGatewaySpoolPath,
)


def _spool_path() -> str:
    path = _resolveGatewaySpoolPath()
    assert path is not None
    return path


def _gateway() -> ClientGateway:
    gw = ClientGateway(base_url="https://api.example.test", token="jwt-user")
    gw._sessionId = "sess-1"
    gw._clientToken = "client-token"
    return gw


def _rows() -> list:
    conn = sqlite3.connect(_spool_path())
    try:
        return conn.execute(
            "SELECT id, payload FROM gateway_event_spool ORDER BY id"
        ).fetchall()
    finally:
        conn.close()


def test_queue_event_persists_to_spool() -> None:
    gw = _gateway()
    gw.queueEvent({"event_type": "input_check", "decision": "warn"})
    rows = _rows()
    assert len(rows) == 1


@pytest.mark.asyncio
async def test_flush_success_deletes_rows() -> None:
    gw = _gateway()
    gw.queueEvent({"event_type": "input_check", "decision": "warn"})
    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = {"accepted": 1}
    gw._client = MagicMock()
    gw._client.is_closed = False
    gw._client.post = AsyncMock(return_value=resp)
    result = await gw.flushEvents()
    assert result["accepted"] == 1
    assert _rows() == []
    assert gw._eventBatch == []


@pytest.mark.asyncio
async def test_transient_failure_keeps_spool_rows() -> None:
    gw = _gateway()
    gw.queueEvent({"event_type": "input_check", "decision": "block"})
    gw._client = MagicMock()
    gw._client.is_closed = False
    gw._client.post = AsyncMock(side_effect=GatewayApiError("offline", 0))
    with pytest.raises(GatewayApiError):
        await gw.flushEvents()
    assert len(_rows()) == 1
    assert len(gw._eventBatch) == 1


@pytest.mark.asyncio
async def test_permanent_failure_deletes_spool_rows() -> None:
    gw = _gateway()
    gw.queueEvent({"event_type": "e", "decision": "warn"})
    gw._client = MagicMock()
    gw._client.is_closed = False
    gw._client.post = AsyncMock(side_effect=GatewayApiError("denied", 403))
    with pytest.raises(GatewayApiError):
        await gw.flushEvents()
    assert _rows() == []
    assert gw._eventBatch == []


@pytest.mark.asyncio
async def test_crash_restart_recovers_events() -> None:
    """Events in the spool surface on a fresh ClientGateway instance."""
    gw1 = _gateway()
    gw1.queueEvent({"event_type": "input_check", "decision": "warn"})
    gw1.queueEvent({"event_type": "output_check", "decision": "allow"})
    assert len(_rows()) == 2

    # Simulate crash — new process instance, same spool file.
    gw2 = _gateway()
    gw2._ensureSpoolLoaded()
    assert len(gw2._eventBatch) == 2
    assert gw2._eventBatch[0]["event_type"] == "input_check"
    # Stale session ids are stripped so re-enrichment binds the new session.
    assert all(e.get("session_id") in (None, "sess-1") for e in gw2._eventBatch)

    resp = MagicMock()
    resp.status_code = 200
    resp.json.return_value = {"accepted": 2}
    gw2._client = MagicMock()
    gw2._client.is_closed = False
    gw2._client.post = AsyncMock(return_value=resp)
    await gw2.flushEvents()
    assert _rows() == []


def test_spool_disabled_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLOY_GATEWAY_SPOOL_PATH", "off")
    assert _resolveGatewaySpoolPath() is None
    monkeypatch.setenv("CLOY_GATEWAY_SPOOL_PATH", "")
    monkeypatch.delenv("CLOY_DATA_DIR", raising=False)
    assert _resolveGatewaySpoolPath().endswith("gateway-spool.db")


def test_spool_cap_drops_oldest(monkeypatch: pytest.MonkeyPatch) -> None:
    from cloy.gateway.clientGateway import _GatewayEventSpool

    path = _spool_path()
    spool = _GatewayEventSpool(path, maxRows=10)
    for i in range(15):
        spool.append({"i": i})
    conn = sqlite3.connect(path)
    rows = conn.execute(
        "SELECT payload FROM gateway_event_spool ORDER BY id"
    ).fetchall()
    conn.close()
    assert len(rows) == 10
    import json

    assert json.loads(rows[0][0])["i"] == 5  # oldest 5 dropped
    spool.close()


def test_spool_byte_quota_drops_oldest(monkeypatch: pytest.MonkeyPatch) -> None:
    """CLOY_GATEWAY_SPOOL_MAX_BYTES caps total stored payload bytes."""
    from cloy.gateway.clientGateway import _GatewayEventSpool

    monkeypatch.setenv("CLOY_GATEWAY_SPOOL_MAX_BYTES", "1024")
    path = _spool_path()
    spool = _GatewayEventSpool(path, maxRows=10_000)
    try:
        for i in range(10):
            spool.append({"i": i, "blob": "x" * 400})
        conn = sqlite3.connect(path)
        try:
            rows = conn.execute(
                "SELECT payload FROM gateway_event_spool ORDER BY id"
            ).fetchall()
            total = conn.execute(
                "SELECT COALESCE(SUM(LENGTH(payload)),0) FROM gateway_event_spool"
            ).fetchone()[0]
        finally:
            conn.close()
        assert int(total) <= 1024
        assert len(rows) < 10
        import json

        assert json.loads(rows[-1][0])["i"] == 9  # newest survives
    finally:
        spool.close()


def test_spool_corrupt_db_recovery() -> None:
    """A corrupt spool DB is quarantined aside and a fresh one is opened."""
    from cloy.gateway.clientGateway import _GatewayEventSpool

    path = _spool_path()
    with open(path, "wb") as fh:
        fh.write(b"\x00" * 512 + b"not-a-sqlite-db" * 64)
    spool = _GatewayEventSpool(path)
    try:
        rowid = spool.append({"event_type": "input_check"})
        assert rowid > 0
        import glob

        assert glob.glob(path + ".corrupt-*"), "corrupt DB not quarantined"
        assert len(_rows()) == 1
    finally:
        spool.close()
