"""L19 (2026-12-10): EnterpriseInfraClient.test_connector posted no body; every connector test route needs one
(`body: ConnectorSaveRequest` / `ConnectorCredentials`), so the live call was a 422 'Field required: body'."""
from __future__ import annotations

from typing import Any

import pytest

from cloy.enterprise_infra import EnterpriseInfraClient

pytestmark = [pytest.mark.unit]


def _client(monkeypatch) -> tuple[EnterpriseInfraClient, list[tuple[Any, ...]]]:
    client = EnterpriseInfraClient(bearer_token="jwt-token-value", base_url="http://127.0.0.1:1")
    sent: list[tuple[Any, ...]] = []
    monkeypatch.setattr(client, "_request", lambda method, path, body=None, params=None: sent.append((method, path, body)) or {"success": True})
    return client, sent


def test_test_connector_sends_a_credentials_body(monkeypatch):
    client, sent = _client(monkeypatch)
    client.test_connector("ticketing", "jira", {"api_token": "x"})
    assert sent == [("POST", "/ticketing/connectors/jira/test", {"credentials": {"api_token": "x"}})]


def test_test_connector_without_credentials_still_sends_an_object(monkeypatch):
    client, sent = _client(monkeypatch)
    client.test_connector("collaboration", "slack")
    assert sent[0][2] == {"credentials": {}}
