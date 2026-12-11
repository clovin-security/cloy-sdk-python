"""SDK-025/SDK-026: status write-back goes to the pipeline PATCH routes (finding status, run remediation status)."""
from __future__ import annotations

import asyncio
from typing import Any

import pytest

from cloy import CloyClient

pytestmark = [pytest.mark.unit]


def _client(monkeypatch) -> tuple[CloyClient, list[dict[str, Any]]]:
    sent: list[dict[str, Any]] = []
    client = CloyClient(api_key="cloy_live_" + "a" * 40, base_url="http://127.0.0.1:1")

    def fake_request(method, path, body=None, **_kw):
        sent.append({"method": method, "path": path, "body": body})
        return {"data": {"changed": True}}

    monkeypatch.setattr(client, "_request", fake_request)
    return client, sent


def test_update_finding_status_patches_the_finding_route(monkeypatch):
    client, sent = _client(monkeypatch)
    client.update_finding_status("f/1", "acknowledged", source="slack", run_id="run-1")
    assert sent == [{"method": "PATCH", "path": "/findings/f%2F1/status", "body": {"status": "acknowledged", "source": "slack", "runId": "run-1"}}]


def test_update_run_status_patches_the_remediation_route(monkeypatch):
    client, sent = _client(monkeypatch)
    client.update_run_status("run-1", "in_remediation", source="pagerduty", metadata={"incidentSysId": "abc"})
    assert sent[0]["method"] == "PATCH" and sent[0]["path"] == "/runs/run-1/remediation-status"
    assert sent[0]["body"] == {"status": "in_remediation", "source": "pagerduty", "metadata": {"incidentSysId": "abc"}}


def test_optional_fields_are_left_out_of_the_body(monkeypatch):
    client, sent = _client(monkeypatch)
    client.update_finding_status("f1", "resolved")
    assert sent[0]["body"] == {"status": "resolved"}
