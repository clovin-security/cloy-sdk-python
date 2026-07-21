#!/usr/bin/env python3
"""Verify pipeline / webhook / extension / MCP integration API flows."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Optional

from cloy import CloyClient
from cloy.exceptions import CloyApiError
from cloy.webhooks import WebhooksClient

DEFAULT_BASE = os.environ.get("CLOY_BASE_URL", "http://localhost:8001")
DEFAULT_PIPELINE_KEY = os.environ.get("CLOY_API_KEY", "")
DEFAULT_EXT_TOKEN = os.environ.get("CLOY_EXT_TOKEN", "")
DEFAULT_JWT = os.environ.get("CLOY_ACCESS_TOKEN", "")


@dataclass
class FlowResult:
    name: str
    method: str
    path: str
    auth: str
    status: str  # PASS | FAIL | SKIP
    http_code: Optional[int] = None
    detail: str = ""


def http_json(
    base_url: str,
    method: str,
    path: str,
    *,
    bearer: Optional[str] = None,
    api_key: Optional[str] = None,
    body: Optional[dict] = None,
) -> tuple[int, Any]:
    url = f"{base_url.rstrip('/')}{path}"
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    if api_key:
        headers["X-Cloy-Api-Key"] = api_key
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, method=method, headers=headers, data=data)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        try:
            payload = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            payload = {"raw": raw[:500]}
        return exc.code, payload


def run_flow(
    results: list[FlowResult],
    name: str,
    method: str,
    path: str,
    auth: str,
    fn: Callable[[], tuple[bool, str, Optional[int]]],
) -> None:
    try:
        ok, detail, code = fn()
        results.append(
            FlowResult(
                name=name,
                method=method,
                path=path,
                auth=auth,
                status="PASS" if ok else "FAIL",
                http_code=code,
                detail=detail,
            )
        )
    except Exception as exc:  # noqa: BLE001 — smoke script
        results.append(
            FlowResult(
                name=name,
                method=method,
                path=path,
                auth=auth,
                status="FAIL",
                detail=str(exc)[:300],
            )
        )


def main() -> int:
    base_url = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BASE
    pipeline_key = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_PIPELINE_KEY
    ext_token = os.environ.get("CLOY_EXT_TOKEN", DEFAULT_EXT_TOKEN)
    jwt = os.environ.get("CLOY_ACCESS_TOKEN", DEFAULT_JWT)

    print(f"Target: {base_url}\n")
    results: list[FlowResult] = []

    # Reachability
    code, _ = http_json(base_url, "GET", "/api/v1/pipeline/health")
    if code == 0:
        results.append(
            FlowResult(
                "API reachable",
                "GET",
                "/api/v1/pipeline/health",
                "none",
                "FAIL",
                None,
                "connection refused or timeout",
            )
        )
        _print_table(results)
        return 1
    reachable = code in (200, 401, 403)
    results.append(
        FlowResult(
            "API reachable",
            "GET",
            "/api/v1/pipeline/health",
            "none",
            "PASS" if reachable else "FAIL",
            code,
            f"health HTTP {code}",
        )
    )
    if not reachable:
        _print_table(results)
        return 1

    if pipeline_key:
        client = CloyClient(api_key=pipeline_key, base_url=base_url)

        def _list_runs() -> tuple[bool, str, Optional[int]]:
            try:
                data = client.list_runs(limit=3)
                total = data.get("total", len(data.get("runs", [])))
                return True, f"total={total}", 200
            except CloyApiError as exc:
                return False, f"{exc.status_code}: {exc.message}", exc.status_code

        run_flow(
            results,
            "Pipeline list runs (SDK)",
            "GET",
            "/api/v1/pipeline/runs",
            "X-Cloy-Api-Key",
            _list_runs,
        )

        def _list_pipeline_webhooks() -> tuple[bool, str, Optional[int]]:
            try:
                hooks = client.list_webhooks()
                return True, f"count={len(hooks)}", 200
            except CloyApiError as exc:
                return False, f"{exc.status_code}: {exc.message}", exc.status_code

        run_flow(
            results,
            "Pipeline webhooks list (API key)",
            "GET",
            "/api/v1/pipeline/webhooks",
            "X-Cloy-Api-Key",
            _list_pipeline_webhooks,
        )
    else:
        for name, path in (
            ("Pipeline list runs (SDK)", "/api/v1/pipeline/runs"),
            ("Pipeline webhooks list (API key)", "/api/v1/pipeline/webhooks"),
        ):
            results.append(
                FlowResult(name, "GET", path, "X-Cloy-Api-Key", "SKIP", None, "CLOY_API_KEY not set")
            )

    if ext_token:
        def _ws_ticket() -> tuple[bool, str, Optional[int]]:
            code, body = http_json(
                base_url,
                "POST",
                "/api/v1/integrations/extension/ws-ticket",
                bearer=ext_token,
                body={},
            )
            if code == 200 and isinstance(body, dict):
                ticket = body.get("data") or body
                return True, f"ticket keys={list(ticket.keys())[:5]}", code
            msg = body.get("message") or body.get("detail") or str(body)[:200]
            return False, f"{code}: {msg}", code

        run_flow(
            results,
            "Extension ws-ticket",
            "POST",
            "/api/v1/integrations/extension/ws-ticket",
            "Bearer cloy_ext_*",
            _ws_ticket,
        )
    else:
        results.append(
            FlowResult(
                "Extension ws-ticket",
                "POST",
                "/api/v1/integrations/extension/ws-ticket",
                "Bearer cloy_ext_*",
                "SKIP",
                None,
                "CLOY_EXT_TOKEN not set",
            )
        )

    if jwt:
        def _tenant_webhooks() -> tuple[bool, str, Optional[int]]:
            wh = WebhooksClient(access_token=jwt, base_url=base_url)
            data = wh.list_webhooks()
            total = data.get("total", len(data.get("webhooks", [])))
            return True, f"total={total}", 200

        run_flow(
            results,
            "Tenant webhooks list (JWT)",
            "GET",
            "/api/v1/webhooks",
            "Bearer JWT",
            _tenant_webhooks,
        )

        def _mcp_tokens() -> tuple[bool, str, Optional[int]]:
            code, body = http_json(
                base_url,
                "GET",
                "/api/v1/integrations/mcp-tokens",
                bearer=jwt,
            )
            if code == 200:
                data = body.get("data", body)
                tokens = data.get("tokens", data.get("items", []))
                if isinstance(tokens, list):
                    return True, f"count={len(tokens)}", code
                return True, "ok", code
            msg = body.get("message") or body.get("detail") or str(body)[:200]
            return False, f"{code}: {msg}", code

        run_flow(
            results,
            "MCP tokens list (JWT)",
            "GET",
            "/api/v1/integrations/mcp-tokens",
            "Bearer JWT",
            _mcp_tokens,
        )

        def _dashboard_runs() -> tuple[bool, str, Optional[int]]:
            code, body = http_json(
                base_url,
                "GET",
                "/api/v1/pipeline/dashboard/runs?limit=3",
                bearer=jwt,
            )
            if code == 200:
                data = body.get("data", body)
                runs = data.get("runs", [])
                return True, f"runs={len(runs)}", code
            msg = body.get("message") or body.get("detail") or str(body)[:200]
            return False, f"{code}: {msg}", code

        run_flow(
            results,
            "Dashboard pipeline runs (JWT)",
            "GET",
            "/api/v1/pipeline/dashboard/runs",
            "Bearer JWT",
            _dashboard_runs,
        )
    else:
        for name, path in (
            ("Tenant webhooks list (JWT)", "/api/v1/webhooks"),
            ("MCP tokens list (JWT)", "/api/v1/integrations/mcp-tokens"),
            ("Dashboard pipeline runs (JWT)", "/api/v1/pipeline/dashboard/runs"),
        ):
            results.append(
                FlowResult(name, "GET", path, "Bearer JWT", "SKIP", None, "CLOY_ACCESS_TOKEN not set")
            )

    _print_table(results)
    failed = sum(1 for r in results if r.status == "FAIL")
    return 1 if failed else 0


def _print_table(results: list[FlowResult]) -> None:
    print(f"{'Status':<6} {'HTTP':<5} {'Flow':<35} {'Path'}")
    print("-" * 100)
    for r in results:
        code = str(r.http_code) if r.http_code is not None else "-"
        print(f"{r.status:<6} {code:<5} {r.name:<35} {r.method} {r.path}")
        if r.detail:
            print(f"       -> {r.detail[:120]}")


if __name__ == "__main__":
    raise SystemExit(main())
