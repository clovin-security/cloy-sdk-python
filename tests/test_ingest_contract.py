"""L19 (2026-12-10): CloyClient.ingest sent {tool, data}; POST /pipeline/ingest requires toolFormat, target and content (live 422 'Field required').
The SDK must send the API contract and read rawFindingsCount from the response."""
from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from cloy import AsyncCloyClient, CloyClient
from cloy.pipeline_helpers import normalize_ingest_body

pytestmark = [pytest.mark.unit]

KEY = "cloy_live_" + "a" * 40
RESPONSE = {"data": {"ingestId": "i1", "runId": "r1", "status": "pending", "toolFormat": "sarif", "rawFindingsCount": 3}}


def test_body_uses_the_api_field_names():
    body = normalize_ingest_body("sarif", {"version": "2.1.0"}, target="repo-a", metadata={"k": "v"})
    assert body["toolFormat"] == "sarif"
    assert body["target"] == "repo-a"
    assert json.loads(body["content"]) == {"version": "2.1.0"}
    assert body["metadata"] == {"k": "v"}
    assert "tool" not in body and "data" not in body


def test_string_content_is_sent_unchanged_and_target_has_a_default():
    body = normalize_ingest_body("nessus", "<xml/>")
    assert body["content"] == "<xml/>"
    assert body["target"]  # the API refuses an empty target


def test_optional_fields_map_to_camel_case():
    body = normalize_ingest_body("zap", "{}", target="t", tool_name="ZAP", analysis_persona="pentester", callback_url="https://h/x")
    assert body["toolName"] == "ZAP" and body["analysisPersona"] == "pentester" and body["callbackUrl"] == "https://h/x"


def test_sync_ingest_sends_the_contract_and_maps_the_count(monkeypatch):
    client = CloyClient(api_key=KEY, base_url="http://127.0.0.1:1")
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr(client, "_request", lambda m, p, body=None, **k: sent.append({"p": p, "b": body}) or RESPONSE)
    result = client.ingest("sarif", "{}", target="t")
    assert sent[0]["p"] == "/ingest" and sent[0]["b"]["toolFormat"] == "sarif" and sent[0]["b"]["content"] == "{}"
    assert result.ingest_id == "i1" and result.findings_ingested == 3 and result.status == "pending"


def test_async_ingest_sends_the_contract(monkeypatch):
    client = AsyncCloyClient(api_key=KEY, base_url="http://127.0.0.1:1")
    sent: list[dict[str, Any]] = []

    async def fake(m, p, body=None, **k):
        sent.append({"p": p, "b": body})
        return RESPONSE

    monkeypatch.setattr(client, "_request", fake)
    result = asyncio.run(client.ingest("sarif", {"a": 1}, target="t", tool_name="x"))
    assert sent[0]["b"]["toolFormat"] == "sarif" and sent[0]["b"]["toolName"] == "x"
    assert json.loads(sent[0]["b"]["content"]) == {"a": 1}
    assert result.findings_ingested == 3
