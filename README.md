# cloy-sdk — Clovin Security Python SDK v2.0.0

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
pip install https://api.clovinsec.com/sdk/cloy_sdk-2.0.0-py3-none-any.whl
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

## Package layout

| Module | Responsibility |
|--------|----------------|
| `cloy.client` | Pipeline API (`CloyClient` / `AsyncCloyClient`) |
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
