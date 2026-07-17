# cloy-sdk — Clovin Security Python SDK v2.0.0

[![PyPI version](https://badge.fury.io/py/cloy-sdk.svg)](https://pypi.org/project/cloy-sdk/)
[![Python](https://img.shields.io/badge/python-3.10+-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Python SDK for the [Clovin Security](https://clovinsec.com).

Trigger AI-powered security scans, manage IDE extension sessions, connect to
client VPNs for remote testing, and intercept/forward HTTP traffic — all from
your Python code or CI/CD pipeline.

## Install

```bash
pip install cloy-sdk
```

## Quick Start

```python
from cloy import CloyClient

client = CloyClient(api_key="cloy_sk_live_...")

result = client.run_and_wait(
    persona="pentester",
    target="https://staging.example.com",
    scan_type="full_scan",
)

print(f"Found {len(result.findings)} findings")
critical = [f for f in result.findings if f.severity == "critical"]
if critical:
    raise SystemExit(f"❌ {len(critical)} critical findings — failing build")
```

## Documentation

Full docs at **[docs.clovinsec.com/sdk](https://docs.clovinsec.com/sdk)**

- [Connection guide](../CONNECTIONS.md) — tokens, clients, webhooks
- [Python SDK Guide](../docs/PYTHON-SDK.md) — v2.0.0 reference

## License

MIT © Clovin Security
