"""Client-side HITL: a deferred call waits for its approval and fails closed."""

from __future__ import annotations

import pytest

from cloy.gateway.clientGateway import ClientGateway, GatewayApiError


def _gw(statuses):
    gw = ClientGateway(base_url="https://api.example.test", token="jwt")
    queue = list(statuses)

    async def fake(approvalId):
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(item, Exception):
            raise item
        return item

    gw.getApprovalStatus = fake  # type: ignore[method-assign]
    return gw


async def _wait(gw, **kw):
    return await gw.waitForApproval("a1", pollSeconds=0.05, maxPollSeconds=0.05, timeoutSeconds=kw.pop("t", 2), **kw)


@pytest.mark.asyncio
async def test_pending_then_approved_allows_one_resend() -> None:
    out = await _wait(_gw([{"status": "pending"}, {"status": "approved", "consumed": False}]))
    assert out["outcome"] == "approved"


@pytest.mark.asyncio
async def test_rejected_expired_and_consumed_fail_closed() -> None:
    assert (await _wait(_gw([{"status": "rejected"}])))["outcome"] == "rejected"
    assert (await _wait(_gw([{"status": "expired"}])))["outcome"] == "expired"
    assert (await _wait(_gw([{"status": "approved", "consumed": True}])))["outcome"] == "rejected"


@pytest.mark.asyncio
async def test_timeout_and_unavailable_fail_closed() -> None:
    assert (await _wait(_gw([{"status": "pending"}]), t=0.12))["outcome"] == "timeout"
    assert (await _wait(_gw([GatewayApiError("nope", 404)])))["outcome"] == "unavailable"
    assert (await _wait(_gw([GatewayApiError("boom", 500)])))["outcome"] == "unavailable"


@pytest.mark.asyncio
async def test_status_read_needs_an_id() -> None:
    gw = ClientGateway(base_url="https://api.example.test", token="jwt")
    with pytest.raises(GatewayApiError):
        await gw.getApprovalStatus(" ")
