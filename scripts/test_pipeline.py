#!/usr/bin/env python3
"""Smoke-test pipeline API key against local or production Cloy API."""

from __future__ import annotations

import os
import sys

from cloy import CloyClient
from cloy.exceptions import CloyApiError

DEFAULT_BASE = os.environ.get("CLOY_BASE_URL", "http://localhost:8001")
DEFAULT_KEY = os.environ.get(
    "CLOY_API_KEY",
    "cloy_live_zXvNCrytBizwDwo_jDUML9SROEnIpXBuLqyA8RkGejw",
)


def main() -> int:
    base_url = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BASE
    api_key = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_KEY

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
        if exc.response_body:
            print(exc.response_body)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
