"""Gateway/proxy identity request helpers (RB-9 SDK residual).

Mirrors backend ``gateway.proxy.proxyIdentityContext`` so language SDKs
can attach identity headers on ``/gateway/proxy/*`` without hand-rolling
header names. Correlation-only headers never trigger enforcement; lease,
attestation, or an explicit workload/identity-context field does.
"""

from __future__ import annotations

import json
from typing import Any, Generator, Mapping, Optional

import httpx

PROXY_IDENTITY_SCOPE = "tool:call"

PROXY_IDENTITY_REQUEST_SCHEMA: dict[str, Any] = {
    "auth": {
        "required": ["Cloy-Gateway-Key | Authorization: Bearer <gateway-key>"],
        "notes": "Data-plane key; distinct from gateway client session token.",
    },
    "identityHeaders": {
        "x-cloy-workload-id": "Trusted workload fingerprint (preferred) or agent id",
        "x-cloy-lease-id": "Credential lease handle (alias: x-cloy-credential-lease-id)",
        "x-cloy-attestation": "JSON attestation record from WorkloadAttestor.issue",
        "x-cloy-attestation-nonce": "Nonce bound to the attestation (optional if in record)",
        "x-cloy-scope": f"Call scope; default {PROXY_IDENTITY_SCOPE}",
        "x-cloy-identity-context": "JSON blob combining the fields above",
        "dpop": "ES256 DPoP proof JWT; required when the lease is key-bound "
        "(alias: x-cloy-dpop)",
    },
    "correlationHeaders": {
        "x-cloy-agent-id": "Agent id for event correlation (does not alone enforce)",
        "x-cloy-run-id": "Run/session id",
        "x-cloy-trace-id": "Trace id (or W3C traceparent)",
    },
    "bodyIdentity": {
        "cloy_identity": {
            "workload_id": "string",
            "lease_id": "string",
            "attestation": "object",
            "nonce": "string",
            "scope": "string",
            "agent_id": "string",
            "run_id": "string",
            "dpop_proof": "string — compact ES256 DPoP JWT",
        },
        "alias": "gateway_identity",
    },
    "endpoints": [
        "POST /gateway/proxy/mcp",
        "POST /gateway/proxy/a2a",
        "POST /gateway/proxy/v1/{provider}/{path}",
    ],
}


def build_proxy_identity_headers(
    *,
    workload_id: str,
    lease_id: Optional[str] = None,
    attestation: Optional[Mapping[str, Any]] = None,
    nonce: Optional[str] = None,
    scope: Optional[str] = None,
    agent_id: Optional[str] = None,
    run_id: Optional[str] = None,
    trace_id: Optional[str] = None,
    dpop_proof: Optional[str] = None,
) -> dict[str, str]:
    """Build the SDK header set for identity-bound ``/gateway/proxy/*`` calls.

    At least one of ``lease_id`` or ``attestation`` must be supplied by the
    caller for enforcement to succeed; this helper only shapes headers.
    """
    headers: dict[str, str] = {
        "x-cloy-workload-id": str(workload_id or "").strip(),
    }
    if lease_id:
        headers["x-cloy-lease-id"] = str(lease_id).strip()
    if attestation and isinstance(attestation, Mapping):
        headers["x-cloy-attestation"] = json.dumps(dict(attestation), separators=(",", ":"))
    if nonce:
        headers["x-cloy-attestation-nonce"] = str(nonce).strip()
    headers["x-cloy-scope"] = str(scope or PROXY_IDENTITY_SCOPE).strip() or PROXY_IDENTITY_SCOPE
    if agent_id:
        headers["x-cloy-agent-id"] = str(agent_id).strip()
    if run_id:
        headers["x-cloy-run-id"] = str(run_id).strip()
    if trace_id:
        headers["x-cloy-trace-id"] = str(trace_id).strip()
    if dpop_proof:
        headers["DPoP"] = str(dpop_proof).strip()
    return headers


def merge_proxy_identity_headers(
    base: Mapping[str, str],
    *,
    workload_id: str = "",
    lease_id: Optional[str] = None,
    attestation: Optional[Mapping[str, Any]] = None,
    nonce: Optional[str] = None,
    scope: Optional[str] = None,
    agent_id: Optional[str] = None,
    run_id: Optional[str] = None,
    trace_id: Optional[str] = None,
    dpop_proof: Optional[str] = None,
) -> dict[str, str]:
    """Merge identity headers into ``base``. Caller-supplied keys win."""
    if not str(workload_id or "").strip():
        return dict(base)
    identity = build_proxy_identity_headers(
        workload_id=workload_id,
        lease_id=lease_id,
        attestation=attestation,
        nonce=nonce,
        scope=scope,
        agent_id=agent_id,
        run_id=run_id,
        trace_id=trace_id,
        dpop_proof=dpop_proof,
    )
    return {**identity, **dict(base)}


class ProxyIdentityAuth(httpx.Auth):
    """httpx auth hook that injects the identity headers on every request.

    Pass as ``httpx.Client(auth=ProxyIdentityAuth(...))`` (or per request).
    Headers already on the request win, so a caller can still override one.
    Nothing is added when ``workload_id`` is empty.
    """

    def __init__(self, **identity: Any) -> None:
        self._identity = dict(identity)

    def auth_flow(
        self, request: httpx.Request
    ) -> Generator[httpx.Request, httpx.Response, None]:
        injected = merge_proxy_identity_headers(
            {key: value for key, value in request.headers.items()}, **self._identity
        )
        for key, value in injected.items():
            if key not in request.headers:
                request.headers[key] = value
        yield request


__all__ = [
    "ProxyIdentityAuth",
    "PROXY_IDENTITY_SCOPE",
    "PROXY_IDENTITY_REQUEST_SCHEMA",
    "build_proxy_identity_headers",
    "merge_proxy_identity_headers",
]
