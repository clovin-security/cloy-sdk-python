#!/usr/bin/env python3
"""Smoke-test browser extension token (cloy_ext_*) via WS ticket mint endpoint."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

DEFAULT_BASE = os.environ.get("CLOY_BASE_URL", "https://api.clovinsec.com")
DEFAULT_TOKEN = os.environ.get(
    "CLOY_EXT_TOKEN",
    "cloy_ext_UI2pvCp5Qr3LOAF2q26E9em7Ntkbgiih0lE3aZV68xsGtr54qR8qzA",
)


def mint_ws_ticket(base_url: str, token: str) -> dict:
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
    base_url = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BASE
    token = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_TOKEN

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


if __name__ == "__main__":
    raise SystemExit(main())
