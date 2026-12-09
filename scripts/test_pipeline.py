#!/usr/bin/env python3
"""Smoke-test pipeline API key against local or production Cloy API.

Requires credentials from the environment or argv — never embeds secrets.

Usage:
    CLOY_API_KEY=cloy_live_... python scripts/test_pipeline.py [base_url] [api_key]

Args:
    base_url: Optional API base (argv[1] or CLOY_BASE_URL).
    api_key: Optional pipeline API key (argv[2] or CLOY_API_KEY).
"""

from __future__ import annotations

import os
import sys

from cloy import CloyClient
from cloy.exceptions import CloyApiError

DEFAULT_BASE = os.environ.get("CLOY_BASE_URL", "https://api.clovinsec.com")


def main() -> int:
    """Run the pipeline API key smoke test.

    Returns:
        0 on success, 1 on failure or missing credentials.
    """
    base_url = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BASE
    api_key = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("CLOY_API_KEY", "")

    if not api_key:
        print("FAIL: CLOY_API_KEY is required (env or argv[2]) — refusing to use embedded secrets")
        return 1

    print(f"Base URL : {base_url}")
    print(f"API key  : {api_key[:16]}...")

    client = CloyClient(api_key=api_key, base_url=base_url)

    try:
        runs = client.list_runs(limit=5)
        total = runs.get("data", {}).get("total", len(runs.get("data", {}).get("runs", [])))
        print(f"OK list_runs — total={total}")
        print(runs)
        return 0
    except CloyApiError as exc:
        print(f"FAIL list_runs — HTTP {exc.status_code}: {exc.message}")
        if exc.response:
            print(exc.response)
        return 1
    finally:
        close = getattr(client, "close", None)
        if callable(close):
            close()


if __name__ == "__main__":
    raise SystemExit(main())
