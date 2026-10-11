"""
Provider Tool Adapters — Cloy skills → framework-native tool schemas

Thin translators that convert persona skills (``SkillInfo`` objects or raw
dicts from ``SkillsClient.list_skills``) into provider-native tool formats
so a developer can wrap cloy's pre-built personas/skills into their own
agent. Provider = adapter, not a hosted service — these functions return
plain dicts ready to hand to the provider SDK.

Usage:
    from cloy import SkillsClient, toAnthropicTools, toOpenAITools

    skills = SkillsClient(api_key="cloy_live_...").list_skills("pentester")
    anthropic_tools = toAnthropicTools(skills, persona="pentester")
    openai_tools = toOpenAITools(skills, persona="pentester")

Note:
    Tool names are sanitized to ``^[A-Za-z0-9_-]{1,64}$`` (the common
    constraint across Anthropic and OpenAI function/tool schemas).
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping, Optional, Union

_SKILL_NAME_SAFE = re.compile(r"[^A-Za-z0-9_-]+")
_MAX_TOOL_NAME = 64

SkillLike = Union[Mapping[str, Any], Any]


def _field(skill: SkillLike, *names: str) -> Any:
    """Read a field from a SkillInfo-like dataclass or wire dict."""
    for name in names:
        if isinstance(skill, Mapping):
            if name in skill and skill[name] is not None:
                return skill[name]
            fm = skill.get("frontmatter")
            if isinstance(fm, Mapping) and fm.get(name) is not None:
                return fm[name]
        else:
            value = getattr(skill, name, None)
            if value is not None:
                return value
            fm = getattr(skill, "frontmatter", None)
            if isinstance(fm, Mapping) and fm.get(name) is not None:
                return fm[name]
    return None


def _sanitize_tool_name(raw: str) -> str:
    """Map a skill/persona id to a provider-safe tool name."""
    cleaned = _SKILL_NAME_SAFE.sub("_", str(raw or "").strip())
    cleaned = cleaned.strip("_")
    return cleaned[:_MAX_TOOL_NAME] if cleaned else "skill"


def _tool_name(skill: SkillLike, persona: Optional[str], name_prefix: str) -> str:
    skill_name = _sanitize_tool_name(str(_field(skill, "name") or "skill"))
    parts = [_sanitize_tool_name(name_prefix)] if name_prefix else []
    if persona:
        parts.append(_sanitize_tool_name(persona))
    parts.append(skill_name)
    joined = "_".join(part for part in parts if part)
    return joined[:_MAX_TOOL_NAME]


def _skill_description(skill: SkillLike, persona: Optional[str]) -> str:
    description = str(_field(skill, "description") or "").strip()
    name = str(_field(skill, "name") or "skill")
    if not description:
        description = f"Cloy {persona + ' ' if persona else ''}skill: {name}"
    subagent = str(_field(skill, "subagent") or "").strip()
    if subagent:
        description = f"{description} (sub-agent: {subagent})"
    return description


def _run_input_schema() -> dict[str, Any]:
    """JSON schema for the cloy agent-run input a skill tool accepts."""
    return {
        "type": "object",
        "properties": {
            "task": {
                "type": "string",
                "description": (
                    "Instruction to hand to the cloy agent run that invokes "
                    "this skill."
                ),
            },
            "target": {
                "type": "string",
                "description": (
                    "Optional target for the skill run (URL, host, repo, "
                    "or application identifier)."
                ),
            },
            "parameters": {
                "type": "object",
                "description": "Optional extra cloy run parameters.",
                "additionalProperties": True,
            },
        },
        "required": ["task"],
    }


def _tool_spec(
    skill: SkillLike, *, persona: Optional[str], name_prefix: str
) -> dict[str, Any]:
    """Build the provider-neutral tool spec for one skill."""
    return {
        "name": _tool_name(skill, persona, name_prefix),
        "description": _skill_description(skill, persona),
        "input_schema": _run_input_schema(),
    }


def toAnthropicTools(
    skills: Iterable[SkillLike],
    *,
    persona: Optional[str] = None,
    name_prefix: str = "cloy",
) -> list[dict[str, Any]]:
    """Convert cloy skills to Anthropic ``tools[]`` entries.

    Args:
        skills: Iterable of SkillInfo or raw skill dicts.
        persona: Optional persona slug embedded in the tool name.
        name_prefix: Tool-name prefix (default ``cloy``).

    Returns:
        List of ``{"name", "description", "input_schema"}`` dicts ready for
        the Anthropic Messages API ``tools`` parameter.
    """
    return [
        _tool_spec(skill, persona=persona, name_prefix=name_prefix)
        for skill in skills
    ]


def toOpenAITools(
    skills: Iterable[SkillLike],
    *,
    persona: Optional[str] = None,
    name_prefix: str = "cloy",
) -> list[dict[str, Any]]:
    """Convert cloy skills to OpenAI function-calling ``tools`` entries.

    Args:
        skills: Iterable of SkillInfo or raw skill dicts.
        persona: Optional persona slug embedded in the tool name.
        name_prefix: Tool-name prefix (default ``cloy``).

    Returns:
        List of ``{"type": "function", "function": {...}}`` dicts ready for
        the OpenAI Chat Completions ``tools`` parameter.
    """
    tools = []
    for skill in skills:
        spec = _tool_spec(skill, persona=persona, name_prefix=name_prefix)
        tools.append(
            {
                "type": "function",
                "function": {
                    "name": spec["name"],
                    "description": spec["description"],
                    "parameters": spec["input_schema"],
                },
            }
        )
    return tools


__all__ = [
    "toAnthropicTools",
    "toOpenAITools",
]
