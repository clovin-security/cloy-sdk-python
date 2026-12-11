from __future__ import annotations

import httpx
import pytest

from cloy.identity import IdentityAdminClient


def test_identity_admin_client_requires_authentication():
    with pytest.raises(ValueError, match="requires bearer_token or api_key"):
        IdentityAdminClient()


def test_inspect_lease_uses_authenticated_tenant_and_hides_private_fields():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "tenant_id": "tenant-from-token",
                "lease": {
                    "leaseId": "lease/1",
                    "workloadId": "fp-1",
                    "scope": "tool:call",
                },
            },
        )

    client = IdentityAdminClient(
        bearer_token="test-token",
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    )
    result = client.inspect_lease("lease/1")

    assert result["lease"]["leaseId"] == "lease/1"
    assert seen[0].url.raw_path == b"/api/v1/identity/zerotrust/leases/lease%2F1"
    assert seen[0].headers["authorization"] == "Bearer test-token"
    assert "tenant" not in str(seen[0].url)


def test_revoke_lease_uses_post_and_no_tenant_override():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={"tenant_id": "tenant-from-token", "lease_id": "lease-1", "revoked": True},
        )

    client = IdentityAdminClient(
        api_key="cloy_test_apikey0123456789",
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    )
    result = client.revoke_lease("lease-1")

    assert result["revoked"] is True
    assert seen[0].method == "POST"
    assert seen[0].url.path == "/api/v1/identity/zerotrust/leases/lease-1/revoke"
    assert "tenant" not in str(seen[0].url)


def test_list_leases_encodes_workload_filter():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"tenant_id": "tenant-from-token", "leases": []})

    client = IdentityAdminClient(
        bearer_token="test-token",
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    )
    assert client.list_leases(workload_id="fp/1")["leases"] == []
    assert seen[0].url.path == "/api/v1/identity/zerotrust/leases"
    assert seen[0].url.params["workloadId"] == "fp/1"


def test_lifecycle_transitions_use_versioned_routes():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"state": "suspended"})

    client = IdentityAdminClient(
        bearer_token="test-token",
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    )
    client.suspend_agent("agent/1", reason="compromised")
    client.reactivate_agent("agent/1")
    client.deprovision_agent("agent/1")

    assert [request.url.raw_path for request in seen] == [
        b"/api/v1/identity/zerotrust/lifecycle/agent%2F1/suspend",
        b"/api/v1/identity/zerotrust/lifecycle/agent%2F1/reactivate",
        b"/api/v1/identity/zerotrust/lifecycle/agent%2F1/deprovision",
    ]
    assert seen[0].read() == b'{"reason":"compromised"}'
    assert seen[1].read() == b"{}"


def test_fingerprint_trust_block_and_remove_use_fingerprint_routes():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.method == "DELETE":
            key = "removed" if "/trust/" in request.url.path else "unblocked"
            return httpx.Response(200, json={key: True})
        return httpx.Response(
            201 if request.url.path.endswith("/fingerprints/trust") else 200,
            json={"fingerprint_hash": "fp/1"},
        )

    client = IdentityAdminClient(
        bearer_token="test-token",
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    )
    trusted = client.trust_fingerprint("fp/1", metadata={"source": "browser"})
    blocked = client.block_fingerprint("fp/1")
    removed = client.remove_trusted_fingerprint("fp/1")
    unblocked = client.unblock_fingerprint("fp/1")

    assert trusted["fingerprint_hash"] == "fp/1"
    assert blocked["fingerprint_hash"] == "fp/1"
    assert removed == {"removed": True}
    assert unblocked == {"unblocked": True}
    assert [request.method for request in seen] == [
        "POST", "POST", "DELETE", "DELETE",
    ]
    assert [request.url.raw_path for request in seen] == [
        b"/api/v1/identity/zerotrust/fingerprints/trust",
        b"/api/v1/identity/zerotrust/fingerprints/block",
        b"/api/v1/identity/zerotrust/fingerprints/trust/fp%2F1",
        b"/api/v1/identity/zerotrust/fingerprints/block/fp%2F1",
    ]
    assert seen[0].read() == (
        b'{"fingerprint_hash":"fp/1","metadata":{"source":"browser"}}'
    )
    assert seen[1].read() == b'{"fingerprint_hash":"fp/1"}'
    assert "tenant" not in str(seen[0].url)


def test_compute_fingerprint_sends_fingerprint_data():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={"fingerprint_hash": "computed-hash", "tenant_id": "tenant-from-token"},
        )

    client = IdentityAdminClient(
        api_key="cloy_test_apikey0123456789",
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    )
    result = client.compute_fingerprint({"user_agent": "UA", "canvas": "x"})

    assert result["fingerprint_hash"] == "computed-hash"
    assert seen[0].url.path == "/api/v1/identity/zerotrust/fingerprints/compute"
    assert seen[0].headers["x-cloy-api-key"] == "cloy_test_apikey0123456789"
    assert seen[0].read() == b'{"fingerprint_data":{"user_agent":"UA","canvas":"x"}}'


def test_evaluate_access_sends_request_context_without_tenant_override():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "allowed": True,
                "action": "allow",
                "decision": "trusted",
                "reason": "trusted fingerprint",
                "fingerprint_hash": "fp-1",
                "requires_challenge": False,
            },
        )

    client = IdentityAdminClient(
        bearer_token="test-token",
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    )
    result = client.evaluate_access(
        "fp-1",
        user_agent="Mozilla/5.0",
        client_ip="203.0.113.7",
        metadata={"category": "browser"},
    )

    assert result["allowed"] is True
    assert result["action"] == "allow"
    assert seen[0].url.path == "/api/v1/identity/zerotrust/evaluate-access"
    assert seen[0].read() == (
        b'{"fingerprint_hash":"fp-1","user_agent":"Mozilla/5.0",'
        b'"client_ip":"203.0.113.7","metadata":{"category":"browser"}}'
    )
    assert "tenant" not in str(seen[0].url)


def test_delegation_allowlist_crud_uses_allowlist_routes():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={"caller": "caller/1", "targets": ["target-a"], "updated_at": "t"},
        )

    client = IdentityAdminClient(
        bearer_token="test-token",
        base_url="https://api.example.test",
        transport=httpx.MockTransport(handler),
    )
    listed = client.list_delegation_allowlist()
    upserted = client.set_delegation_allowlist("caller/1", ["target-a", "target-b"])
    removed = client.remove_delegation_allowlist("caller/1")
    trimmed = client.remove_delegation_allowlist_target("caller/1", "target/1")

    assert listed["caller"] == "caller/1"
    assert upserted["targets"] == ["target-a"]
    assert removed["caller"] == "caller/1"
    assert trimmed["targets"] == ["target-a"]
    assert [request.method for request in seen] == ["GET", "POST", "DELETE", "DELETE"]
    assert [request.url.raw_path for request in seen] == [
        b"/api/v1/identity/delegation-allowlist",
        b"/api/v1/identity/delegation-allowlist",
        b"/api/v1/identity/delegation-allowlist/caller%2F1",
        b"/api/v1/identity/delegation-allowlist/caller%2F1/targets/target%2F1",
    ]
    assert seen[1].read() == b'{"caller":"caller/1","targets":["target-a","target-b"]}'
    assert "tenant" not in str(seen[0].url)
