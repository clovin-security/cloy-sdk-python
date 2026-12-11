"""SDK coverage decisions (SDK-066..SDK-074): which platform areas an API key may reach, and the guarded client.

Read-only areas send GET only; "run" areas send GET and POST only; UI-only areas build no client and send nothing.
Every request path must stay inside the area's own route prefixes.
"""
from __future__ import annotations

import httpx
import pytest

from cloy import CloyNotSupportedError, PLATFORM_AREAS, PlatformAreaClient, api_key_access_table
from cloy.exceptions import CloyApiError

pytestmark = [pytest.mark.unit]

KEY = "cloy_test_" + "a" * 40
BASE = "https://api.example.test"


def _client(area: str, handler=None, **kw) -> PlatformAreaClient:
    return PlatformAreaClient(
        area,
        api_key=KEY,
        base_url=BASE,
        transport=httpx.MockTransport(handler or (lambda r: httpx.Response(200, json={"ok": True}))),
        **kw,
    )


def test_every_sdk_coverage_row_has_a_decision():
    rows = {a.row for a in PLATFORM_AREAS.values()}
    assert rows == {f"SDK-0{n}" for n in range(66, 75)}
    for area in PLATFORM_AREAS.values():
        assert area.access in {"read", "run", "ui-only"}
        assert area.reason
        if area.access == "ui-only":
            assert area.prefixes == ()
        else:
            assert area.prefixes and all(p.startswith("/api/v1/") for p in area.prefixes)


def test_decisions_match_the_agreed_split():
    access = {k: a.access for k, a in PLATFORM_AREAS.items()}
    assert access["post_quantum"] == "read"
    assert access["data_security"] == "read"
    assert access["agent_assurance"] == "read"
    assert access["asvm"] == "run"
    assert access["compliance"] == "run"
    assert access["workflows"] == "run"
    assert access["email_browser_security"] == "ui-only"
    assert access["soc_and_domains"] == "ui-only"
    assert access["org_and_billing"] == "ui-only"


@pytest.mark.parametrize("area", ["email_browser_security", "soc_and_domains", "org_and_billing"])
def test_ui_only_areas_build_no_client(area):
    with pytest.raises(CloyNotSupportedError) as err:
        PlatformAreaClient(area, api_key=KEY, base_url=BASE)
    assert area in str(err.value)
    assert "dashboard" in str(err.value)


def test_unknown_area_is_a_value_error():
    with pytest.raises(ValueError, match="Unknown platform area"):
        PlatformAreaClient("nope", api_key=KEY)


def test_requires_a_credential():
    with pytest.raises(ValueError, match="requires bearer_token or api_key"):
        PlatformAreaClient("asvm")


def test_mcp_token_is_refused_before_any_request():
    with pytest.raises(ValueError):
        PlatformAreaClient("asvm", api_key="cloy_mcp_" + "a" * 40)


def test_read_area_sends_get_with_api_key_header_and_query():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"items": []})

    client = _client("data_security", handler)
    assert client.get("/data-security/inventory", params={"limit": 5}) == {"items": []}
    assert seen[0].method == "GET"
    assert seen[0].url.raw_path == b"/api/v1/data-security/inventory?limit=5"
    assert seen[0].headers["x-cloy-api-key"] == KEY
    assert "tenant" not in str(seen[0].url)


def test_read_area_refuses_post_without_a_request():
    seen: list[httpx.Request] = []
    client = _client("post_quantum", lambda r: seen.append(r) or httpx.Response(200, json={}))
    with pytest.raises(CloyNotSupportedError):
        client.post("/post-quantum/scan", json_body={})
    assert seen == []


def test_run_area_allows_post_and_sets_idempotency_key():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(202, json={"scanId": "s1"})

    client = _client("asvm", handler)
    assert client.post("/asvm/scans", json_body={"target": "example.com"}) == {"scanId": "s1"}
    assert seen[0].method == "POST"
    assert seen[0].url.raw_path == b"/api/v1/asvm/scans"
    assert seen[0].headers["idempotency-key"]


@pytest.mark.parametrize(
    "path",
    [
        "/organizations/members",  # another area's prefix
        "/compliance/../organizations/members",
        "/compliance/%2e%2e/organizations",
        "/compliance/%2E%2E/organizations",
        "/compliance//evil",
        "/compliance\\evil",
        "/compliance?x=1",
        "/compliance#frag",
        "compliance/frameworks",
        "https://evil.example/compliance",
        "/complianceX/frameworks",
        "",
    ],
)
def test_paths_outside_the_area_prefix_are_refused_without_a_request(path):
    seen: list[httpx.Request] = []
    client = _client("compliance", lambda r: seen.append(r) or httpx.Response(200, json={}))
    with pytest.raises(ValueError):
        client.get(path)
    assert seen == []


def test_compliance_area_covers_its_four_route_families():
    client = _client("compliance")
    for path in ("/compliance/frameworks", "/domains/risk-management/risks", "/evidence/items", "/reports/list"):
        assert client.get(path) == {"ok": True}


def test_error_response_becomes_cloy_api_error():
    client = _client("workflows", lambda r: httpx.Response(403, json={"detail": "Insufficient permissions"}))
    with pytest.raises(CloyApiError) as err:
        client.get("/workflows")
    assert err.value.status_code == 403
    assert "Insufficient permissions" in str(err.value)


def test_non_json_error_body_is_truncated_not_leaked():
    client = _client("workflows", lambda r: httpx.Response(502, text="x" * 5000))
    with pytest.raises(CloyApiError) as err:
        client.get("/workflows")
    assert err.value.status_code == 502
    assert len(str(err.value)) < 400


def test_access_table_lists_every_row_for_the_docs():
    table = api_key_access_table()
    assert [r["row"] for r in table] == sorted(r["row"] for r in table)
    assert {r["access"] for r in table} == {"read", "run", "ui-only"}
    assert all(r["reason"] for r in table)
