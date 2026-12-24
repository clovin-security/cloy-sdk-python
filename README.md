# cloy-sdk — Clovin Security Python SDK v2.0.2

[![PyPI version](https://badge.fury.io/py/cloy-sdk.svg)](https://pypi.org/project/cloy-sdk/)
[![Python](https://img.shields.io/badge/python-3.10+-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Python SDK for [Clovin Security](https://clovinsec.com).

Trigger AI-powered security scans, manage IDE extension sessions, connect to
client VPNs for remote testing, and intercept/forward HTTP traffic — all from
Python or CI/CD.

## Install

```bash
curl -fsSL https://api.clovinsec.com/sdk/install.sh | bash
# Windows PowerShell: iwr -useb https://api.clovinsec.com/sdk/install.ps1 | iex
```

We do not publish this SDK on PyPI: install it only from the address above.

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

REST clients take a user JWT or a platform API key (`cloy_live_*`, `cloy_test_*`). They raise `CloyAuthError` (a `ValueError`) on a
`cloy_mcp_*` token (only `McpProtocolClient` uses it) and on a `cloy_ext_*` token (extension WebSocket only).
`ProxyClient` takes an extension token or a user JWT.

## Platform areas and API keys

`PlatformAreaClient` reaches the areas that have no dedicated client. A key may read posture and inventory, and run
scans, assessments and workflows; people, billing, mailbox and response administration stays in the dashboard. The
server still applies the key owner's permissions on every call.

| Area (`area=`) | Key access | Calls allowed |
|---|---|---|
| `post_quantum`, `data_security`, `agent_assurance` | read | GET |
| `asvm`, `compliance`, `workflows` | run | GET, POST |
| `email_browser_security`, `soc_and_domains`, `org_and_billing` | dashboard only | none (`CloyNotSupportedError`) |

```python
from cloy import PlatformAreaClient

asvm = PlatformAreaClient("asvm", api_key=os.environ["CLOY_API_KEY"])
scan = asvm.post("/asvm/scans", json_body={"target": "staging.example.com"})
```

Paths are relative to `/api/v1` and must stay inside the area's route prefixes; `api_key_access_table()` lists them.

## Credentials

The SDK validates credentials before any request leaves the process and raises
`CloyAuthError` (a `ValueError` subclass) with a message that never contains the
key.

| Credential | Accepted by |
|------------|-------------|
| `cloy_live_*`, `cloy_test_*` platform API keys (also legacy `cloy_sk_*`) | REST clients |
| OAuth / session bearer token (JWT) | REST clients |
| `cloy_mcp_*` | `McpProtocolClient` only |

Keys are never logged, and `redact_secrets()` masks them in exception messages;
client `repr()` output shows only the base URL.

### Rotating keys

Pass a callable instead of a fixed key. It is called for every request, so a
rotated key is picked up without rebuilding the client:

```python
from cloy import CloyClient

client = CloyClient(api_key_provider=lambda: secrets_store.current_cloy_key())
```

The provider may return an API key or a bearer token. `CloyClient` and
`AsyncCloyClient` support `api_key_provider`.

## Request headers and upgrade signals

Every request carries `X-Cloy-SDK-Name` and `X-Cloy-SDK-Version`. When the API
returns `Deprecation`, `Sunset` or `X-Cloy-Min-SDK-Version` (when the installed
SDK is older), the SDK emits a `cloy.CloySdkWarning` through Python's `warnings`
module and never raises. Optionally receive them as a callback
`(kind, value, path)` where `kind` is `deprecation`, `sunset` or
`min_sdk_version`:

```python
client = CloyClient(api_key="cloy_live_...", on_warning=lambda kind, value, path: log(kind, value))

import cloy
cloy.set_sdk_warning_handler(lambda kind, value, path: ...)  # process-wide, all clients
```

## Retries and timeouts

Only `429` and `503` responses are retried, up to 3 times, and only for
idempotent calls (`GET`, `HEAD`, `OPTIONS`, `PUT`, `DELETE`) or calls where you
pass an explicit `idempotency_key`. Delay is exponential with full jitter, and a
server `Retry-After` (seconds or HTTP date, capped at 120 s) always wins. Timeouts
and network errors are not retried blindly.

The client-wide timeout is set with `timeout=`. Override it for a block of calls:

```python
from cloy import request_timeout

with request_timeout(5.0):
    client.get_run_status(run_id)
```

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
- Source: <https://github.com/clovin-security/cloy-sdk-python>

## License

MIT © Clovin Security
