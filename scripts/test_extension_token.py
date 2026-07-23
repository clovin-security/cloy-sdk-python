#!/usr/bin/env python3
"""Smoke-test browser extension token (cloy_ext_*) via WS ticket mint endpoint.

Requires credentials from the environment or argv — never embeds secrets.

Usage:
    CLOY_EXT_TOKEN=cloy_ext_... python scripts/test_extension_token.py [base_url] [token]

Args:
    base_url: Optional API base (argv[1] or CLOY_BASE_URL).
    token: Optional extension token (argv[2] or CLOY_EXT_TOKEN).
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

DEFAULT_BASE = os.environ.get("CLOY_BASE_URL", "https://api.clovinsec.com")


def mint_ws_ticket(base_url: str, token: str) -> dict:
    """Mint a WebSocket ticket using an extension bearer token.

    Args:
        base_url: Cloy API base URL.
        token: Extension token (``cloy_ext_*``).

    Returns:
        Parsed JSON response body.

    Raises:
        urllib.error.HTTPError: On non-2xx HTTP responses.
        urllib.error.URLError: On network failures.
    """
    url = f"{base_url.rstrip('/')}/api/v1/integrations/extension/ws-ticket"
    req = urllib.request.Request(
        url,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        data=b"{}",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode())


def main() -> int:
    """Run the extension token smoke test.

    Returns:
        0 on success, 1 on failure or missing credentials.
    """
    base_url = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BASE
    token = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("CLOY_EXT_TOKEN", "")

    if not token:
        print("FAIL: CLOY_EXT_TOKEN is required (env or argv[2]) — refusing to use embedded secrets")
        return 1

    print(f"Base URL : {base_url}")
    print(f"Token    : {token[:20]}...")

    try:
        result = mint_ws_ticket(base_url, token)
        ticket = result.get("data", {})
        print("OK ws-ticket minted")
        print(json.dumps(ticket, indent=2)[:500])
        return 0
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors="replace")
        print(f"FAIL ws-ticket — HTTP {exc.code}: {body[:500]}")
        return 1
    except urllib.error.URLError as exc:
        print(f"FAIL ws-ticket — network error: {exc}")
        return 1
    except json.JSONDecodeError as exc:
        print(f"FAIL ws-ticket — invalid JSON response: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
