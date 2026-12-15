"""R25-10 live finding (SDK-008): GET /api/v1/integrations/vpn/providers returns a
bare JSON array, but VpnClient._request -> parse_response_json raises
"JSON response was not an object" on success bodies that are not dicts, so
list_providers() always failed live. The client must accept the array body.
"""
from __future__ import annotations

import httpx
import pytest

from cloy.vpn import VpnClient

pytestmark = [pytest.mark.unit]


def _client(handler) -> VpnClient:
    client = VpnClient(bearer_token="t" * 30, base_url="http://127.0.0.1:1")
    client._http = httpx.Client(base_url="http://127.0.0.1:1", transport=httpx.MockTransport(handler))
    return client


def test_list_providers_accepts_bare_array_response():
    payload = [
        {"id": "tailscale", "name": "Tailscale", "protocol": "WireGuard", "category": "mesh",
         "description": "mesh", "required_fields": ["api_key"], "optional_fields": []},
        {"id": "openvpn", "name": "OpenVPN", "protocol": "OpenVPN", "category": "commercial",
         "description": "ovpn", "required_fields": ["server", "username", "password"], "optional_fields": []},
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/integrations/vpn/providers"
        return httpx.Response(200, json=payload)

    providers = _client(handler).list_providers()
    assert [p.id for p in providers] == ["tailscale", "openvpn"]
    assert providers[0].category == "mesh"


def test_list_providers_still_raises_on_error_body():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"detail": "Enterprise plan required"})

    from cloy.vpn import VpnApiError

    with pytest.raises(VpnApiError):
        _client(handler).list_providers()
