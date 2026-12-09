#!/usr/bin/env python3
"""Verify pipeline / webhook / extension / MCP integration API flows.

Requires credentials from the environment — never embeds secrets.
Missing credentials cause SKIP (not invented PASS).

Usage:
    CLOY_API_KEY=... CLOY_EXT_TOKEN=... CLOY_ACCESS_TOKEN=... \\
      python scripts/verify_integration_flows.py [base_url]

Args:
    base_url: Optional API base (argv[1] or CLOY_BASE_URL).
"""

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
from cloy.webhooks import WebhooksApiError, WebhooksClient

DEFAULT_BASE = os.environ.get("CLOY_BASE_URL", "https://api.clovinsec.com")


@dataclass
class FlowResult:
    """Result row for one integration flow check.

    Attributes:
        name: Human-readable flow name.
        method: HTTP method.
        path: API path exercised.
        auth: Auth scheme description.
        status: PASS | FAIL | SKIP.
        http_code: Optional HTTP status code.
        detail: Short diagnostic message.
    """

    name: str
    method: str
    path: str
    auth: str
    status: str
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
    """Perform an HTTP JSON request and return ``(status, payload)``.

    Args:
        base_url: API base URL.
        method: HTTP method.
        path: Absolute API path.
        bearer: Optional bearer token.
        api_key: Optional ``X-Cloy-Api-Key`` value.
        body: Optional JSON body.

    Returns:
        Tuple of HTTP status code and parsed JSON (or raw wrapper on decode failure).

    Raises:
        urllib.error.URLError: On connection failures.
    """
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
            if not raw:
                return resp.status, {}
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError as exc:
                return resp.status, {"raw": raw[:500], "jsonError": str(exc)}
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
    """Execute one flow and append a PASS/FAIL result.

    Args:
        results: Accumulator list.
        name: Flow display name.
        method: HTTP method label.
        path: API path label.
        auth: Auth scheme label.
        fn: Callable returning ``(ok, detail, http_code)``.
    """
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
    except (CloyApiError, WebhooksApiError, urllib.error.URLError, ValueError, TypeError, OSError) as exc:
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
    """Run all configured integration flow checks.

    Returns:
        0 when no FAIL rows; 1 when any FAIL or API unreachable.
    """
    base_url = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BASE
    pipeline_key = os.environ.get("CLOY_API_KEY", "")
    if len(sys.argv) > 2 and sys.argv[2]:
        pipeline_key = sys.argv[2]
    ext_token = os.environ.get("CLOY_EXT_TOKEN", "")
    jwt = os.environ.get("CLOY_ACCESS_TOKEN", "")

    print(f"Target: {base_url}\n")
    results: list[FlowResult] = []

    try:
        code, _ = http_json(base_url, "GET", "/api/v1/pipeline/health")
    except urllib.error.URLError as exc:
        results.append(
            FlowResult(
                "API reachable",
                "GET",
                "/api/v1/pipeline/health",
                "none",
                "FAIL",
                None,
                f"connection error: {exc}",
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
            status, body = http_json(
                base_url,
                "POST",
                "/api/v1/integrations/extension/ws-ticket",
                bearer=ext_token,
                body={},
            )
            if status == 200 and isinstance(body, dict):
                ticket = body.get("data") or body
                return True, f"ticket keys={list(ticket.keys())[:5]}", status
            msg = body.get("message") or body.get("detail") or str(body)[:200]
            return False, f"{status}: {msg}", status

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
            wh = WebhooksClient(bearer_token=jwt, base_url=base_url)
            try:
                data = wh.list_webhooks()
                total = data.get("total", len(data.get("webhooks", [])))
                return True, f"total={total}", 200
            except WebhooksApiError as exc:
                return False, f"{exc.status_code}: {exc}", exc.status_code
            finally:
                wh.close()

        run_flow(
            results,
            "Tenant webhooks list (JWT)",
            "GET",
            "/api/v1/webhooks",
            "Bearer JWT",
            _tenant_webhooks,
        )

        def _mcp_tokens() -> tuple[bool, str, Optional[int]]:
            status, body = http_json(
                base_url,
                "GET",
                "/api/v1/integrations/mcp-tokens",
                bearer=jwt,
            )
            if status == 200:
                data = body.get("data", body) if isinstance(body, dict) else {}
                tokens = data.get("tokens", data.get("items", [])) if isinstance(data, dict) else None
                if isinstance(tokens, list):
                    return True, f"count={len(tokens)}", status
                return False, f"{status}: unexpected tokens payload shape", status
            msg = body.get("message") or body.get("detail") or str(body)[:200]
            return False, f"{status}: {msg}", status

        run_flow(
            results,
            "MCP tokens list (JWT)",
            "GET",
            "/api/v1/integrations/mcp-tokens",
            "Bearer JWT",
            _mcp_tokens,
        )

        def _dashboard_runs() -> tuple[bool, str, Optional[int]]:
            status, body = http_json(
                base_url,
                "GET",
                "/api/v1/pipeline/dashboard/runs?limit=3",
                bearer=jwt,
            )
            if status == 200:
                data = body.get("data", body) if isinstance(body, dict) else {}
                runs = data.get("runs", []) if isinstance(data, dict) else []
                return True, f"runs={len(runs)}", status
            msg = body.get("message") or body.get("detail") or str(body)[:200]
            return False, f"{status}: {msg}", status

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
    """Print a compact status table for flow results.

    Args:
        results: Flow result rows.
    """
    print(f"{'Status':<6} {'HTTP':<5} {'Flow':<35} {'Path'}")
    print("-" * 100)
    for r in results:
        code = str(r.http_code) if r.http_code is not None else "-"
        print(f"{r.status:<6} {code:<5} {r.name:<35} {r.method} {r.path}")
        if r.detail:
            print(f"       -> {r.detail[:120]}")


if __name__ == "__main__":
    raise SystemExit(main())
