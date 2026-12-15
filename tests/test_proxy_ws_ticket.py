"""R25-10 live finding (SDK-009): ProxyClient connected to
/ws/browser-extension?token=<cloy_ext_*> but the backend accepts only a
one-time ?ticket=cloy_wst_* minted via POST
/api/v1/integrations/extension/ws-ticket — every connect was closed 4001.
The client must mint a ticket from the session token and pass ?ticket=.
"""
from __future__ import annotations

import httpx
import pytest

from cloy.proxy import ProxyClient, ProxyConfig

pytestmark = [pytest.mark.unit]


def _client(**kw) -> ProxyClient:
    return ProxyClient(ProxyConfig(session_token="cloy_ext_" + "a" * 40, **kw))


def test_api_base_derives_from_ws_endpoint():
    c = _client(ws_endpoint="wss://api.example.com/ws/browser-extension")
    assert c._api_base == "https://api.example.com"
    c2 = _client(ws_endpoint="ws://127.0.0.1:8011/ws/browser-extension")
    assert c2._api_base == "http://127.0.0.1:8011"
    c3 = _client(api_base_url="http://localhost:9999")
    assert c3._api_base == "http://localhost:9999"


def test_mint_ws_ticket_posts_bearer_and_returns_ticket(monkeypatch):
    seen = {}

    def fake_request(method, url, **kw):
        seen["method"] = method
        seen["url"] = url
        seen["headers"] = kw.get("headers")
        return httpx.Response(200, json={"success": True, "data": {"ticket": "cloy_wst_abc", "expires_at": "2026-12-14T00:00:00Z"}})

    monkeypatch.setattr(httpx, "request", fake_request)
    c = _client(ws_endpoint="wss://api.example.com/ws/browser-extension")
    ticket = c._mint_ws_ticket()
    assert ticket == "cloy_wst_abc"
    assert seen["method"] == "POST"
    assert seen["url"] == "https://api.example.com/api/v1/integrations/extension/ws-ticket"
    assert seen["headers"]["Authorization"].startswith("Bearer cloy_ext_")


def test_mint_ws_ticket_fails_closed_without_session_token():
    c = ProxyClient(ProxyConfig(session_token=""))
    with pytest.raises(Exception):
        c._mint_ws_ticket()


def test_ws_url_uses_ticket_param_not_token():
    c = _client(ws_endpoint="wss://api.example.com/ws/browser-extension")
    url = c._ws_url("cloy_wst_xyz")
    assert "ticket=cloy_wst_xyz" in url
    assert "mode=intercept" in url
    assert "client=python-sdk" in url
    assert "token=" not in url


def test_default_include_pattern_intercepts_real_urls():
    """R25-10: '*' must match full URLs (it contains '/'); the old [^/]* glob
    made the default include_patterns=['*'] reject every http(s) URL."""
    from cloy.proxy import _match_glob

    assert _match_glob("https://example.com/", "*") is True
    assert _match_glob("https://example.com/api/v1/users", "*") is True
    assert _match_glob("https://example.com/favicon.ico", "*/favicon.ico") is True
    assert _match_glob("https://example.com/api/v1/users", "https://example.com/*") is True
    assert _match_glob("https://other.com/x", "https://example.com/*") is False


def test_intercept_request_records_event_with_default_config():
    c = _client()
    rid = c.intercept_request(method="GET", url="https://example.com/", protocol="https")
    assert rid
    assert c.get_stats()["totalRequests"] == 1
    assert len(c._queue) == 1
