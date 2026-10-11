"""Tests for AgentsClient / SkillsClient / PersonasClient + provider adapters.

All HTTP is mocked with respx — no live backend.
"""

from __future__ import annotations

import pytest
import respx
import httpx

from cloy import (
    AgentRunStatus,
    AgentsClient,
    AsyncAgentsClient,
    AsyncPersonasClient,
    AsyncSkillsClient,
    PersonasClient,
    SkillInfo,
    SkillsClient,
    toAnthropicTools,
    toOpenAITools,
)
from cloy.exceptions import CloyApiError

BASE = "https://api.test"
KEY = "cloy_live_testkey1234567890"


def _make_agents() -> AgentsClient:
    return AgentsClient(api_key=KEY, base_url=BASE)


def _make_skills() -> SkillsClient:
    return SkillsClient(api_key=KEY, base_url=BASE)


def _make_personas() -> PersonasClient:
    return PersonasClient(api_key=KEY, base_url=BASE)


# ---------------------------------------------------------------------------
# AgentsClient
# ---------------------------------------------------------------------------


@respx.mock
def test_agents_run_returns_run_id():
    route = respx.post(f"{BASE}/api/v1/agents/pentester/runs").mock(
        return_value=httpx.Response(
            202,
            json={
                "success": True,
                "data": {
                    "runId": "run-abc",
                    "id": "run-abc",
                    "agentId": "a1",
                    "agentName": "pentester",
                    "status": "queued",
                    "taskId": "run-abc",
                },
            },
        )
    )
    client = _make_agents()
    run_id = client.run("pentester", "Enumerate subdomains")
    assert run_id == "run-abc"
    sent = route.calls.last.request
    import json as _json

    body = _json.loads(sent.content)
    assert body["task"] == "Enumerate subdomains"
    assert sent.headers["X-Cloy-Api-Key"] == KEY
    assert "Idempotency-Key" in sent.headers
    client.close()


@respx.mock
def test_agents_run_dict_input_maps_fields():
    respx.post(f"{BASE}/api/v1/agents/agent-9/runs").mock(
        return_value=httpx.Response(
            202, json={"success": True, "data": {"runId": "r2"}}
        )
    )
    client = _make_agents()
    run_id = client.run(
        "agent-9",
        {
            "task": "triage",
            "target": "https://ex.example",
            "parameters": {"depth": 2},
            "metadata": {"src": "sdk"},
        },
    )
    assert run_id == "r2"
    sent = respx.calls.last.request
    import json as _json

    body = _json.loads(sent.content)
    assert body["task"] == "triage"
    assert body["target"] == "https://ex.example"
    assert body["parameters"] == {"depth": 2}
    assert body["metadata"] == {"src": "sdk"}
    client.close()


def test_agents_run_rejects_empty_input():
    client = _make_agents()
    with pytest.raises(ValueError):
        client.run("agent-9", {})
    client.close()


@respx.mock
def test_agents_run_status_typed_model():
    respx.get(f"{BASE}/api/v1/agents/runs/run-abc").mock(
        return_value=httpx.Response(
            200,
            json={
                "success": True,
                "data": {
                    "runId": "run-abc",
                    "status": "running",
                    "rawStatus": "in_progress",
                    "agentId": "a1",
                    "persona": "pentester",
                    "iterations": 3,
                    "findingsCount": 2,
                    "createdAt": "2026-01-01T00:00:00Z",
                    "metadata": {"k": "v"},
                },
            },
        )
    )
    client = _make_agents()
    status = client.run_status("run-abc")
    assert isinstance(status, AgentRunStatus)
    assert status.runId == "run-abc"
    assert status.status == "running"
    assert status.rawStatus == "in_progress"
    assert status.persona == "pentester"
    assert status.iterations == 3
    assert status.metadata == {"k": "v"}
    # alias
    status2 = client.get_run("run-abc")
    assert status2.runId == "run-abc"
    client.close()


@respx.mock
def test_agents_list_agents():
    respx.get(f"{BASE}/api/v1/agents").mock(
        return_value=httpx.Response(
            200,
            json={
                "success": True,
                "data": {"agents": [{"id": "a1", "name": "pentester"}]},
            },
        )
    )
    client = _make_agents()
    rows = client.list()
    assert rows == [{"id": "a1", "name": "pentester"}]
    client.close()


@respx.mock
def test_agents_run_raises_on_error_status():
    respx.post(f"{BASE}/api/v1/agents/nope/runs").mock(
        return_value=httpx.Response(404, json={"detail": "No agent found"})
    )
    client = _make_agents()
    with pytest.raises(CloyApiError):
        client.run("nope", "task")
    client.close()


@respx.mock
async def test_async_agents_run_and_status():
    respx.post(f"{BASE}/api/v1/agents/pentester/runs").mock(
        return_value=httpx.Response(
            202, json={"success": True, "data": {"runId": "ar1"}}
        )
    )
    respx.get(f"{BASE}/api/v1/agents/runs/ar1").mock(
        return_value=httpx.Response(
            200,
            json={
                "success": True,
                "data": {"runId": "ar1", "status": "completed"},
            },
        )
    )
    async with AsyncAgentsClient(api_key=KEY, base_url=BASE) as client:
        run_id = await client.run("pentester", "task")
        assert run_id == "ar1"
        status = await client.run_status("ar1")
        assert status.status == "completed"


# ---------------------------------------------------------------------------
# SkillsClient
# ---------------------------------------------------------------------------


_SKILL_LIST_PAYLOAD = {
    "success": True,
    "persona": "pentester",
    "count": 1,
    "skills": [
        {
            "name": "waf_bypass",
            "file": "/skills/waf_bypass.md",
            "description": "WAF bypass methodology",
            "subagent": "web-recon",
            "allowedTools": ["http_request"],
            "tags": ["web"],
            "frameworks": ["OWASP"],
            "version": "1.0",
            "maturity": "stable",
            "kbNamespace": "pentester",
            "kbTopics": ["waf"],
        }
    ],
}


@respx.mock
def test_skills_list_skills_typed():
    respx.get(f"{BASE}/api/v1/agents/skills/pentester").mock(
        return_value=httpx.Response(200, json=_SKILL_LIST_PAYLOAD)
    )
    client = _make_skills()
    skills = client.list_skills("pentester")
    assert len(skills) == 1
    s = skills[0]
    assert isinstance(s, SkillInfo)
    assert s.name == "waf_bypass"
    assert s.description == "WAF bypass methodology"
    assert s.subagent == "web-recon"
    assert s.allowedTools == ["http_request"]
    assert s.kbTopics == ["waf"]
    client.close()


@respx.mock
def test_skills_get_skill_returns_frontmatter_and_body():
    respx.get(f"{BASE}/api/v1/agents/skills/pentester/waf_bypass").mock(
        return_value=httpx.Response(
            200,
            json={
                "success": True,
                "persona": "pentester",
                "skill": {
                    "name": "waf_bypass",
                    "file": "/skills/waf_bypass.md",
                    "frontmatter": {
                        "name": "waf-bypass",
                        "description": "WAF bypass methodology",
                        "allowed_tools": ["http_request"],
                    },
                    "body": "# WAF Bypass\n\nSteps...",
                },
            },
        )
    )
    client = _make_skills()
    skill = client.get_skill("pentester", "waf_bypass")
    assert skill.name == "waf_bypass"
    assert skill.body.startswith("# WAF Bypass")
    assert skill.frontmatter["description"] == "WAF bypass methodology"
    assert skill.allowedTools == ["http_request"]
    client.close()


@respx.mock
async def test_async_skills_list_and_get():
    respx.get(f"{BASE}/api/v1/agents/skills/pentester").mock(
        return_value=httpx.Response(200, json=_SKILL_LIST_PAYLOAD)
    )
    respx.get(f"{BASE}/api/v1/agents/skills/pentester/waf_bypass").mock(
        return_value=httpx.Response(
            200,
            json={
                "success": True,
                "skill": {
                    "name": "waf_bypass",
                    "frontmatter": {"description": "d"},
                    "body": "body",
                },
            },
        )
    )
    async with AsyncSkillsClient(api_key=KEY, base_url=BASE) as client:
        skills = await client.list_skills("pentester")
        assert skills[0].name == "waf_bypass"
        skill = await client.get_skill("pentester", "waf_bypass")
        assert skill.body == "body"


# ---------------------------------------------------------------------------
# PersonasClient
# ---------------------------------------------------------------------------


@respx.mock
def test_personas_list_typed():
    respx.get(f"{BASE}/api/v1/agents/personas").mock(
        return_value=httpx.Response(
            200,
            json={
                "success": True,
                "personas": [
                    {
                        "id": "pentester",
                        "name": "Penetration Tester",
                        "description": "Offensive testing",
                        "icon": "shield",
                        "requiresTarget": True,
                        "capabilities": ["TA0043"],
                        "fields": [],
                        "integrations": [],
                    }
                ],
                "count": 1,
            },
        )
    )
    client = _make_personas()
    personas = client.list()
    assert len(personas) == 1
    p = personas[0]
    assert p.id == "pentester"
    assert p.requiresTarget is True
    assert p.capabilities == ["TA0043"]
    client.close()


@respx.mock
async def test_async_personas_list():
    respx.get(f"{BASE}/api/v1/agents/personas").mock(
        return_value=httpx.Response(
            200,
            json={
                "success": True,
                "personas": [{"id": "socAnalyst", "name": "SOC Analyst"}],
            },
        )
    )
    async with AsyncPersonasClient(api_key=KEY, base_url=BASE) as client:
        personas = await client.list()
        assert personas[0].id == "socAnalyst"


# ---------------------------------------------------------------------------
# Provider adapters
# ---------------------------------------------------------------------------


def _sample_skills() -> list[SkillInfo]:
    return [
        SkillInfo(
            name="waf_bypass",
            description="WAF bypass methodology",
            subagent="web-recon",
        ),
        SkillInfo(name="sqli_scan", description="SQL injection sweep"),
    ]


def test_to_anthropic_tools_shape():
    tools = toAnthropicTools(_sample_skills(), persona="pentester")
    assert len(tools) == 2
    t = tools[0]
    assert t["name"] == "cloy_pentester_waf_bypass"
    assert "WAF bypass methodology" in t["description"]
    assert "web-recon" in t["description"]
    schema = t["input_schema"]
    assert schema["type"] == "object"
    assert "task" in schema["properties"]
    assert schema["required"] == ["task"]


def test_to_anthropic_tools_accepts_dicts():
    tools = toAnthropicTools(
        [{"name": "x", "description": "d"}], persona="p", name_prefix="acme"
    )
    assert tools[0]["name"] == "acme_p_x"


def test_to_anthropic_tools_sanitizes_names():
    tools = toAnthropicTools([{"name": "weird skill.name!!"}])
    assert tools[0]["name"] == "cloy_weird_skill_name"


def test_to_openai_tools_shape():
    tools = toOpenAITools(_sample_skills(), persona="pentester")
    assert len(tools) == 2
    t = tools[0]
    assert t["type"] == "function"
    fn = t["function"]
    assert fn["name"] == "cloy_pentester_waf_bypass"
    assert "WAF bypass methodology" in fn["description"]
    assert fn["parameters"]["required"] == ["task"]


def test_to_openai_tools_empty_description_falls_back():
    tools = toOpenAITools([{"name": "x"}], persona="p")
    assert "x" in tools[0]["function"]["description"]


def test_adapter_round_trip_from_list_payload():
    """SkillInfo parsed from the real list wire shape feeds the adapters."""
    skill = SkillInfo.from_dict(_SKILL_LIST_PAYLOAD["skills"][0])
    tools = toAnthropicTools([skill], persona="pentester")
    assert tools[0]["name"] == "cloy_pentester_waf_bypass"
