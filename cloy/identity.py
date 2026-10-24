"""Tenant-scoped operator client for the CLOY identity administration API."""

from __future__ import annotations

from typing import Any, Optional
from urllib.parse import quote

import httpx

from .auth import build_auth_headers
from .constants import DEFAULT_BASE_URL, DEFAULT_TIMEOUT, USER_AGENT
from .exceptions import CloyApiError

BASE_PATH = "/api/v1/identity"


class IdentityAdminClient:
    """Admin API client for agent lifecycle, lease and trust operations.

    The client uses the authenticated tenant from its bearer token/API key;
    methods never accept a client-supplied tenant override.
    """

    def __init__(
        self,
        *,
        bearer_token: str = "",
        api_key: str = "",
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        if not bearer_token and not api_key:
            raise ValueError("IdentityAdminClient requires bearer_token or api_key")
        self._auth_headers = build_auth_headers(
            bearer_token=bearer_token or None,
            api_key=api_key or None,
        )
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._transport = transport

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        url = f"{self._base_url}{BASE_PATH}{path}"
        headers = {
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
            **self._auth_headers,
        }
        with httpx.Client(
            timeout=self._timeout,
            transport=self._transport,
        ) as client:
            response = client.request(
                method,
                url,
                headers=headers,
                json=json_body,
            )
        try:
            body = response.json() if response.content else {}
        except (ValueError, TypeError):
            body = {"detail": (response.text or "")[:240]}
        if response.status_code >= 400:
            detail = body.get("detail") if isinstance(body, dict) else None
            message = str(detail or f"Identity {method} {path} failed")
            raise CloyApiError(message, status_code=response.status_code, response=body)
        return body if isinstance(body, dict) else {}

    def list_agents(self) -> dict[str, Any]:
        """List lifecycle records for the authenticated tenant."""
        return self._request("GET", "/zerotrust/lifecycle")

    def lifecycle_summary(self) -> dict[str, Any]:
        """Lifecycle state counts and the dormant review bucket."""
        return self._request("GET", "/zerotrust/lifecycle/summary")

    def suspend_agent(self, agent_id: str, *, reason: str = "") -> dict[str, Any]:
        """Suspend one agent identity; revokes leases and delegation grants."""
        body: dict[str, Any] = {}
        if reason:
            body["reason"] = reason
        return self._request(
            "POST",
            f"/zerotrust/lifecycle/{quote(str(agent_id), safe='')}/suspend",
            json_body=body,
        )

    def reactivate_agent(self, agent_id: str) -> dict[str, Any]:
        """Return a suspended or dormant agent to active."""
        return self._request(
            "POST",
            f"/zerotrust/lifecycle/{quote(str(agent_id), safe='')}/reactivate",
            json_body={},
        )

    def deprovision_agent(self, agent_id: str, *, reason: str = "") -> dict[str, Any]:
        """Terminate one agent identity (terminal; revokes everything)."""
        body: dict[str, Any] = {}
        if reason:
            body["reason"] = reason
        return self._request(
            "POST",
            f"/zerotrust/lifecycle/{quote(str(agent_id), safe='')}/deprovision",
            json_body=body,
        )

    def inspect_lease(self, lease_id: str) -> dict[str, Any]:
        """Inspect one lease; the API withholds signing material."""
        return self._request(
            "GET", f"/zerotrust/leases/{quote(str(lease_id), safe='')}"
        )

    def list_leases(self, *, workload_id: Optional[str] = None) -> dict[str, Any]:
        """List indexed shared leases for the authenticated tenant."""
        params = f"?workloadId={quote(workload_id, safe='')}" if workload_id else ""
        return self._request("GET", f"/zerotrust/leases{params}")

    def revoke_lease(self, lease_id: str) -> dict[str, Any]:
        """Revoke one opaque lease handle."""
        return self._request(
            "POST",
            f"/zerotrust/leases/{quote(str(lease_id), safe='')}/revoke",
            json_body={},
        )

    def renew_lease(self, lease_id: str, *, ttl_seconds: Optional[int] = None) -> dict[str, Any]:
        """Lifecycle-gated renewal through the shared credential store."""
        body: dict[str, Any] = {"leaseId": str(lease_id)}
        if ttl_seconds is not None:
            body["ttlSeconds"] = int(ttl_seconds)
        return self._request("POST", "/zerotrust/leases/renew", json_body=body)

    def rotate_lease(self, lease_id: str, *, ttl_seconds: Optional[int] = None) -> dict[str, Any]:
        """Lifecycle-gated rotation through the shared credential store."""
        body: dict[str, Any] = {"leaseId": str(lease_id)}
        if ttl_seconds is not None:
            body["ttlSeconds"] = int(ttl_seconds)
        return self._request("POST", "/zerotrust/leases/rotate", json_body=body)

    def explain_delegation(self, agent_id: str, *, scope: str = "") -> dict[str, Any]:
        """Explain one agent's delegation chain, scopes and provenance."""
        params = f"?scope={quote(scope, safe='')}" if scope else ""
        return self._request(
            "GET",
            f"/zerotrust/delegation/{quote(str(agent_id), safe='')}/explain{params}",
        )

    def revoke_delegation(self, agent_id: str) -> dict[str, Any]:
        """Revoke one agent's delegation grants (descendant fan-out)."""
        return self._request(
            "POST",
            f"/zerotrust/delegation/{quote(str(agent_id), safe='')}/revoke",
            json_body={},
        )

    def list_delegation_allowlist(self) -> dict[str, Any]:
        """List the tenant's delegation-allowlist rows (caller → targets)."""
        return self._request("GET", "/delegation-allowlist")

    def set_delegation_allowlist(
        self, caller: str, targets: list[str]
    ) -> dict[str, Any]:
        """Create or replace one caller's allowed delegation targets."""
        return self._request(
            "POST",
            "/delegation-allowlist",
            json_body={
                "caller": str(caller),
                "targets": [str(target) for target in targets],
            },
        )

    def remove_delegation_allowlist(self, caller: str) -> dict[str, Any]:
        """Delete a caller's entire allowlist row (fail-closed)."""
        return self._request(
            "DELETE",
            f"/delegation-allowlist/{quote(str(caller), safe='')}",
        )

    def remove_delegation_allowlist_target(
        self, caller: str, target: str
    ) -> dict[str, Any]:
        """Remove one target from a caller's allowlist row."""
        return self._request(
            "DELETE",
            f"/delegation-allowlist/{quote(str(caller), safe='')}"
            f"/targets/{quote(str(target), safe='')}",
        )

    def list_enforcement_decisions(
        self, *, before: str = "", limit: int = 100
    ) -> dict[str, Any]:
        """List recent enforcement denials (keyset pagination)."""
        params: list[str] = []
        if before:
            params.append(f"before={quote(before, safe='')}")
        params.append(f"limit={int(limit)}")
        return self._request(
            "GET", f"/zerotrust/enforcement/decisions?{'&'.join(params)}"
        )

    def dry_run_enforcement(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Evaluate the enforcement pipeline recording nothing."""
        return self._request(
            "POST", "/zerotrust/enforcement/dry-run", json_body=payload
        )

    def list_ssf_receivers(self) -> dict[str, Any]:
        """List registered SSF push receivers."""
        return self._request("GET", "/zerotrust/ssf/receivers")

    def register_ssf_receiver(self, url: str, *, label: str = "") -> dict[str, Any]:
        """Register one SSRF-validated SSF push receiver."""
        return self._request(
            "POST",
            "/zerotrust/ssf/receivers",
            json_body={"url": url, "label": label},
        )

    def remove_ssf_receiver(self, receiver_id: str) -> dict[str, Any]:
        """Remove one SSF push receiver."""
        return self._request(
            "DELETE",
            f"/zerotrust/ssf/receivers/{quote(str(receiver_id), safe='')}",
        )

    def rotate_signer_key(self) -> dict[str, Any]:
        """Rotate the tenant's artifact-signer key (previous stays verifiable)."""
        return self._request("POST", "/zerotrust/keys/rotate", json_body={})

    def export_audit_receipt(self) -> dict[str, Any]:
        """Export a signed audit-chain receipt (Art. 12 evidence)."""
        return self._request("GET", "/zerotrust/audit-chain/export")

    def get_jwks(self) -> dict[str, Any]:
        """Get public tenant signing keys; private key material is never returned."""
        return self._request("GET", "/zerotrust/jwks")

    def get_trust_metrics(self) -> dict[str, Any]:
        """Get tenant-scoped workload/agent trust metrics."""
        return self._request("GET", "/observability/identity-trust-metrics")

    def trust_fingerprint(
        self,
        fingerprint_hash: str,
        *,
        metadata: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Register a trusted client fingerprint."""
        body: dict[str, Any] = {"fingerprint_hash": fingerprint_hash}
        if metadata is not None:
            body["metadata"] = metadata
        return self._request("POST", "/zerotrust/fingerprints/trust", json_body=body)

    def block_fingerprint(self, fingerprint_hash: str) -> dict[str, Any]:
        """Block a client fingerprint."""
        return self._request(
            "POST",
            "/zerotrust/fingerprints/block",
            json_body={"fingerprint_hash": fingerprint_hash},
        )

    def remove_trusted_fingerprint(self, fingerprint_hash: str) -> dict[str, Any]:
        """Remove a trusted fingerprint."""
        return self._request(
            "DELETE",
            "/zerotrust/fingerprints/trust/"
            f"{quote(str(fingerprint_hash), safe='')}",
        )

    def unblock_fingerprint(self, fingerprint_hash: str) -> dict[str, Any]:
        """Unblock a fingerprint."""
        return self._request(
            "DELETE",
            "/zerotrust/fingerprints/block/"
            f"{quote(str(fingerprint_hash), safe='')}",
        )

    def compute_fingerprint(self, fingerprint_data: dict[str, Any]) -> dict[str, Any]:
        """Compute a fingerprint from client data."""
        return self._request(
            "POST",
            "/zerotrust/fingerprints/compute",
            json_body={"fingerprint_data": fingerprint_data},
        )

    def evaluate_access(
        self,
        fingerprint_hash: str,
        *,
        user_agent: str = "",
        client_ip: str = "",
        metadata: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Evaluate an access request against zero-trust policies."""
        body: dict[str, Any] = {"fingerprint_hash": fingerprint_hash}
        if user_agent:
            body["user_agent"] = user_agent
        if client_ip:
            body["client_ip"] = client_ip
        if metadata is not None:
            body["metadata"] = metadata
        return self._request("POST", "/zerotrust/evaluate-access", json_body=body)


__all__ = ["IdentityAdminClient"]
