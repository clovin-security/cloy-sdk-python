"""Lane I (2026-11-12): 10 SDK methods call routes that do not exist for API keys (/pipeline/runs/{id}/retry|export, /pipeline/core/agents/swarms|sessions|schedules):
every call was a 404. They now fail immediately with CloyNotSupportedError and send no request."""
from __future__ import annotations

import asyncio

import pytest

from cloy import CloyClient
from cloy.exceptions import CloyNotSupportedError

pytestmark = [pytest.mark.unit]

SYNC_CALLS = [
    ("retry_run", ("00000000-0000-4000-8000-000000000000",)),
    ("compare_runs", ("a", "b")),
    ("export_findings", ("00000000-0000-4000-8000-000000000000",)),
    ("create_swarm", ("parallel", [])),
    ("run_swarm", ("x",)),
    ("get_swarm", ("x",)),
    ("get_session_share_url", ("x",)),
    ("list_active_sessions", ()),
    ("create_schedule", ({},)),
    ("list_schedules", ()),
    ("delete_schedule", ("x",)),
]


@pytest.mark.parametrize("name,args", SYNC_CALLS)
def test_unsupported_methods_fail_without_a_request(monkeypatch, name, args):
    client = CloyClient(api_key="cloy_live_" + "a" * 40, base_url="http://127.0.0.1:1")
    sent = []
    monkeypatch.setattr(client, "_request", lambda *a, **k: sent.append(a) or {})
    with pytest.raises(CloyNotSupportedError) as err:
        getattr(client, name)(*args)
    assert name in str(err.value)
    assert sent == []
    assert isinstance(err.value, NotImplementedError)


def test_async_client_methods_fail_the_same_way():
    from cloy import AsyncCloyClient

    client = AsyncCloyClient(api_key="cloy_live_" + "a" * 40, base_url="http://127.0.0.1:1")
    with pytest.raises(CloyNotSupportedError):
        asyncio.run(client.retry_run("00000000-0000-4000-8000-000000000000"))
    with pytest.raises(CloyNotSupportedError):
        asyncio.run(client.list_schedules())
