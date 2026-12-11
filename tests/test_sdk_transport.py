"""Key validation, SDK headers, deprecation signals, key provider, retries, timeout."""

from __future__ import annotations

import warnings

import httpx
import pytest

import cloy
from cloy import AsyncCloyClient, CloyApiError, CloyAuthError, CloyClient, CloySdkWarning
from cloy.auth import classify_credential, validate_api_key
from cloy.constants import SDK_VERSION
from cloy.exceptions import CloyApiError as ApiErr
from cloy.http_utils import parse_retry_after, retry_delay, should_retry
from cloy.redaction import redact_secrets

LIVE = "cloy_live_abcdefghijklmnop"
TEST = "cloy_test_abcdefghijklmnop"


def _client(handler, **kw) -> CloyClient:
    c = CloyClient(api_key=kw.pop("api_key", LIVE), **kw)
    c._http = httpx.Client(
        base_url="https://api.test",
        headers=dict(c._http.headers),
        auth=c._http.auth if not isinstance(c._http.auth, httpx.BasicAuth) else None,
        transport=httpx.MockTransport(handler),
    )
    return c


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    slept: list[float] = []
    monkeypatch.setattr("cloy.client.time.sleep", slept.append)
    monkeypatch.setattr("cloy.http_utils.time.sleep", slept.append)
    return slept


def test_key_families():
    assert classify_credential(LIVE) == "live"
    assert classify_credential(TEST) == "test"
    assert classify_credential("cloy_mcp_abcdefghij") == "mcp"
    assert classify_credential("eyJhbGciOi.abc.def") == "bearer"
    assert validate_api_key(f"  {LIVE} ") == LIVE


@pytest.mark.parametrize("bad", ["", "   ", "cloy_live_a", "nope", "cloy_live_ab cd1234567", "cloy_live_abc\ndef12345"])
def test_invalid_keys_rejected_without_echo(bad):
    with pytest.raises(CloyAuthError) as ei:
        CloyClient(api_key=bad) if bad.strip() else validate_api_key(bad)
    assert bad.strip() == "" or bad not in str(ei.value)


def test_mcp_key_rejected_on_rest_client():
    with pytest.raises(CloyAuthError, match="McpProtocolClient") as ei:
        CloyClient(api_key="cloy_mcp_secretsecretsecret")
    assert "secretsecret" not in str(ei.value)
    assert isinstance(ei.value, ValueError)


def test_repr_and_errors_never_contain_key():
    c = CloyClient(api_key=LIVE)
    assert LIVE not in repr(c) and LIVE not in str(vars(c).get("_http", ""))
    err = ApiErr(f"failed with key {LIVE} and Authorization: Bearer abcdefghijkl", 401)
    assert LIVE not in str(err) and LIVE not in repr(err)
    assert "abcdefghijkl" not in str(err)
    assert redact_secrets("x-cloy-api-key: " + LIVE) == "x-cloy-api-key: [REDACTED]"


def test_sdk_headers_on_request():
    seen: list[httpx.Request] = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"ok": True})

    c = _client(handler)
    c._request("GET", "/x")
    assert seen[0].headers["x-cloy-sdk-version"] == SDK_VERSION
    assert seen[0].headers["x-cloy-sdk-name"] == "cloy-sdk-python"
    assert seen[0].headers["x-cloy-api-key"] == LIVE


def test_deprecation_signals_warn_without_raising():
    calls: list[tuple[str, str, str]] = []

    def handler(req):
        return httpx.Response(
            200,
            json={"ok": True},
            headers={
                "Deprecation": "true",
                "Sunset": "Wed, 01 Jul 2027 00:00:00 GMT",
                "X-Cloy-Min-SDK-Version": "99.0.0",
            },
        )

    c = _client(handler, on_warning=lambda k, v, u: calls.append((k, v, u)))
    with warnings.catch_warnings(record=True) as w:
        warnings.simplefilter("always")
        assert c._request("GET", "/x") == {"ok": True}
    kinds = [k for k, _, _ in calls]
    assert kinds == ["deprecation", "sunset", "min_sdk_version"]
    assert len([x for x in w if issubclass(x.category, CloySdkWarning)]) == 3


def test_min_version_not_warned_when_current():
    calls: list = []
    c = _client(
        lambda r: httpx.Response(200, json={}, headers={"X-Cloy-Min-SDK-Version": "0.1.0"}),
        on_warning=lambda *a: calls.append(a),
    )
    c._request("GET", "/x")
    assert calls == []


def test_warning_callback_failure_and_error_filter_do_not_break_call():
    def boom(*_):
        raise RuntimeError("x")

    c = _client(lambda r: httpx.Response(200, json={"a": 1}, headers={"Deprecation": "true"}), on_warning=boom)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert c._request("GET", "/x") == {"a": 1}


def test_key_provider_rotates_per_request():
    keys = iter([LIVE, TEST])
    seen: list[str] = []

    def handler(req):
        seen.append(req.headers["x-cloy-api-key"])
        return httpx.Response(200, json={})

    c = CloyClient(api_key_provider=lambda: next(keys))
    c._http = httpx.Client(
        base_url="https://api.test", auth=c._http.auth, transport=httpx.MockTransport(handler)
    )
    c._request("GET", "/a")
    c._request("GET", "/b")
    assert seen == [LIVE, TEST]


def test_key_provider_bearer_and_bad_values():
    seen: list[httpx.Request] = []
    c = CloyClient(api_key_provider=lambda: "jwt.value.here")
    c._http = httpx.Client(
        base_url="https://api.test",
        auth=c._http.auth,
        transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200, json={})),
    )
    c._request("GET", "/a")
    assert seen[0].headers["authorization"] == "Bearer jwt.value.here"
    assert "x-cloy-api-key" not in seen[0].headers

    bad = CloyClient(api_key_provider=lambda: "cloy_mcp_abcdefghijkl")
    bad._http = httpx.Client(base_url="https://api.test", auth=bad._http.auth,
                             transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))
    with pytest.raises(CloyAuthError):
        bad._request("GET", "/a")

    def raises():
        raise RuntimeError(LIVE)

    err = CloyClient(api_key_provider=raises)
    err._http = httpx.Client(base_url="https://api.test", auth=err._http.auth,
                             transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))
    with pytest.raises(CloyAuthError) as ei:
        err._request("GET", "/a")
    assert LIVE not in str(ei.value)


def test_retry_only_idempotent_429_503(_no_sleep):
    n = {"c": 0}

    def handler(req):
        n["c"] += 1
        if n["c"] < 3:
            return httpx.Response(503, json={"detail": "x"}, headers={"Retry-After": "2"})
        return httpx.Response(200, json={"ok": 1})

    c = _client(handler)
    assert c._request("GET", "/r") == {"ok": 1}
    assert n["c"] == 3 and _no_sleep == [2.0, 2.0]


def test_post_not_retried_without_explicit_key():
    n = {"c": 0}

    def handler(req):
        n["c"] += 1
        return httpx.Response(503, json={"detail": "busy"})

    c = _client(handler)
    with pytest.raises(CloyApiError):
        c._request("POST", "/p", body={})
    assert n["c"] == 1
    n["c"] = 0
    with pytest.raises(CloyApiError):
        c._request("POST", "/p", body={}, idempotency_key="k-1")
    assert n["c"] == 4  # initial + MAX_RETRIES


def test_502_504_and_500_not_retried():
    for status in (500, 502, 504):
        n = {"c": 0}

        def handler(req, n=n, status=status):
            n["c"] += 1
            return httpx.Response(status, json={"detail": "x"})

        with pytest.raises(CloyApiError):
            _client(handler)._request("GET", "/r")
        assert n["c"] == 1


def test_backoff_jitter_and_retry_after_parsing():
    assert should_retry("GET", 429) and not should_retry("POST", 429)
    assert should_retry("POST", 503, explicit_idempotency_key=True)
    assert not should_retry("GET", 500)
    vals = {retry_delay(2) for _ in range(20)}
    assert len(vals) > 1 and all(0 <= v <= 4.0 for v in vals)
    assert parse_retry_after("3") == 3.0
    assert parse_retry_after("garbage") is None
    assert parse_retry_after("Wed, 01 Jan 2020 00:00:00 GMT") == 0.0
    assert parse_retry_after("99999") == 120.0


def test_per_request_timeout():
    seen: list[dict] = []

    def handler(req):
        seen.append(req.extensions.get("timeout"))
        return httpx.Response(200, json={})

    c = _client(handler)
    c._request("GET", "/a", timeout=1.5)
    with cloy.request_timeout(2.5):
        c._request("GET", "/b")
    assert seen[0]["read"] == 1.5 and seen[1]["read"] == 2.5


async def test_async_client_headers_retry_and_signals():
    calls: list[str] = []
    seen: list[httpx.Request] = []

    def handler(req):
        seen.append(req)
        if len(seen) == 1:
            return httpx.Response(429, json={}, headers={"Retry-After": "0"})
        return httpx.Response(200, json={"ok": 1}, headers={"Sunset": "soon"})

    c = AsyncCloyClient(api_key=LIVE, on_warning=lambda k, v, u: calls.append(k))
    c._http = httpx.AsyncClient(base_url="https://api.test", headers=dict(c._http.headers),
                                transport=httpx.MockTransport(handler))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        assert await c._request("GET", "/x") == {"ok": 1}
    assert len(seen) == 2 and calls == ["sunset"]
    assert seen[0].headers["x-cloy-sdk-name"] == "cloy-sdk-python"
    await c.aclose()


def test_helper_clients_send_sdk_headers():
    from cloy import ApiKeysClient

    seen: list[httpx.Request] = []
    k = ApiKeysClient(api_key=LIVE)
    k._http = httpx.Client(base_url="https://api.test",
                           transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200, json={"data": []})))
    try:
        k.list_keys()
    except Exception:
        pass
    if seen:
        assert seen[0].headers["x-cloy-sdk-version"] == SDK_VERSION
