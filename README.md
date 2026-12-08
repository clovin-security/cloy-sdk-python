# cloy-sdk — Clovin Security Python SDK v2.0.1

[![PyPI version](https://badge.fury.io/py/cloy-sdk.svg)](https://pypi.org/project/cloy-sdk/)
[![Python](https://img.shields.io/badge/python-3.10+-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Python SDK for [Clovin Security](https://clovinsec.com).

Trigger AI-powered security scans, manage IDE extension sessions, connect to
client VPNs for remote testing, and intercept/forward HTTP traffic — all from
Python or CI/CD.

## Install

```bash
pip install cloy-sdk
```

Private / API-hosted wheel (production path):

```bash
pip install https://api.clovinsec.com/sdk/cloy_sdk-2.0.1-py3-none-any.whl
```

## Quick Start

```python
from cloy import CloyClient

client = CloyClient(api_key="cloy_live_...")

result = client.run_and_wait(
    persona="pentester",
    target="https://staging.example.com",
    scan_type="full_scan",
)

print(f"Found {len(result.findings)} findings")
critical = [f for f in result.findings if f.severity == "critical"]
if critical:
    raise SystemExit(f"{len(critical)} critical findings — failing build")
```

## Identity administration

Use `IdentityAdminClient` for tenant-scoped operator actions. The SDK never
accepts a client tenant override; the backend derives tenant scope from the
authenticated credential.

```python
import os

from cloy import IdentityAdminClient

identity = IdentityAdminClient(api_key=os.environ["CLOY_API_KEY"])
agents = identity.list_agents()
leases = identity.list_leases()
lease = identity.inspect_lease("opaque-lease-id-from-secure-store")

# Lease revocation is immediate and should be explicitly authorized.
identity.revoke_lease(lease["lease"]["leaseId"])
```

The client supports lifecycle reads, lease list/inspect/revoke/renew/rotate,
JWKS and identity trust metrics. Lease handles are sensitive; keep them in
approved secrets storage and do not place them in logs or model prompts.

## Which credential goes where

REST clients take a user JWT or a platform API key (`cloy_live_*`, `cloy_test_*`). They raise `ValueError` on a
`cloy_mcp_*` token (only `McpProtocolClient` uses it) and on a `cloy_ext_*` token (extension WebSocket only).
`ProxyClient` takes an extension token or a user JWT.

## Package layout

| Module | Responsibility |
|--------|----------------|
| `cloy.client` | Pipeline API (`CloyClient` / `AsyncCloyClient`) |
| `cloy.identity` | Tenant-scoped agent/workload identity administration |
| `cloy.extensions` | IDE extension sessions + browser commands |
| `cloy.auth` | Auth header builders (`build_auth_headers`, `build_mcp_auth_headers`) |
| `cloy.constants` | Shared version, timeouts, retry policy |
| `cloy.exceptions` | Typed API errors |
| `cloy.formatters` | Markdown / Slack / Jira / SARIF / CSV / HTML |

## Documentation

- [SDK overview](https://docs.clovinsec.com/sdk)
- Source SSOT: `CLOY/plugin-zone/cloy-sdk-python/`
- Platform docs: `00-A-DOCS/MODULES/APP/PLUGINS/SDK.md`

## License

MIT © Clovin Security
