"""
Pipeline Request Normalization

Utility functions for normalizing pipeline API request bodies across
the sync and async clients. Handles legacy field aliases, camelCase
mapping, and scan type selection.

Usage:
    from cloy.pipeline_helpers import normalize_pipeline_run_body
    body = normalize_pipeline_run_body(persona="pentester", target="...", scan_type="quick_scan")

Note:
    All POST requests include an Idempotency-Key header
    to prevent duplicate execution on network retry.
"""

from __future__ import annotations

import json
from typing import Any

_SCAN_TYPES = frozenset({
    "full_scan", "quick_scan", "targeted", "retest", "recon", "compliance_check",
})
_PIPELINE_RUN_TYPES = frozenset({
    "agent_scan", "tool_ingest", "webhook_trigger",
})


def normalize_pipeline_run_body(
    *,
    persona: str,
    target: str,
    scan_type: str | None = None,
    run_type: str | None = None,
    pipeline_run_type: str | None = None,
    max_iterations: int | None = None,
    timeout: int | None = None,
    vulnerability_types: list[str] | None = None,
    custom_instructions: str | None = None,
    callback_url: str | None = None,
    metadata: dict[str, Any] | None = None,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Map SDK scan depth to backend ``metadata.scanType`` (not ``runType``).

    Handles the legacy ``run_type`` alias — if it matches a known scan
    type it is promoted to ``metadata.scanType``; if it matches a pipeline
    run type it sets the top-level ``runType`` field.

    Args:
        persona: Agent persona to use for the scan.
        target: URL or target identifier to scan.
        scan_type: Scan depth (quick_scan, full_scan, targeted, etc.).
        run_type: Legacy alias for scan_type or pipeline_run_type.
        pipeline_run_type: Pipeline run type (agent_scan, tool_ingest, etc.).
        max_iterations: Maximum agent iterations for the scan.
        timeout: Timeout in seconds.
        vulnerability_types: Filter to specific vulnerability types.
        custom_instructions: Custom instructions for the agent.
        callback_url: URL to POST results to when complete.
        metadata: Additional metadata to attach to the run.
        config: Additional configuration for the run.

    Returns:
        Normalized request body dict suitable for the pipeline API.
    """
    meta: dict[str, Any] = dict(metadata or {})
    effective_scan = scan_type
    effective_pipeline_run = pipeline_run_type

    if run_type:
        if run_type in _SCAN_TYPES:
            effective_scan = effective_scan or run_type
        elif run_type in _PIPELINE_RUN_TYPES:
            effective_pipeline_run = effective_pipeline_run or run_type

    if effective_scan and "scanType" not in meta:
        meta["scanType"] = effective_scan

    body: dict[str, Any] = {
        "persona": persona,
        "target": target,
        "metadata": meta,
    }
    if effective_pipeline_run:
        body["runType"] = effective_pipeline_run
    if max_iterations is not None:
        body["maxIterations"] = max_iterations
    if timeout is not None:
        body["timeout"] = timeout
    if vulnerability_types:
        body["vulnerabilityTypes"] = vulnerability_types
    if custom_instructions:
        body["customInstructions"] = custom_instructions
    if callback_url:
        body["callbackUrl"] = callback_url
    if config:
        body["config"] = config
    return body


def normalize_pipeline_kwargs(kwargs: dict[str, Any]) -> dict[str, Any]:
    """Normalize camelCase kwargs from AsyncCloyClient.start_run.

    Converts snake_case keys to camelCase and applies the same
    scan_type/run_type resolution logic as ``normalize_pipeline_run_body``.

    Args:
        kwargs: Raw keyword arguments dict (may contain snake_case keys).

    Returns:
        Normalized body dict with camelCase keys suitable for the API.
    """
    scan_type = kwargs.pop("scan_type", None) or kwargs.pop("scanType", None)
    run_type = kwargs.pop("run_type", None) or kwargs.pop("runType", None)
    pipeline_run_type = kwargs.pop("pipeline_run_type", None) or kwargs.pop("pipelineRunType", None)
    metadata = kwargs.pop("metadata", None)
    config = kwargs.pop("config", None)

    if run_type and run_type in _SCAN_TYPES and not scan_type:
        scan_type = run_type
        run_type = None

    meta = dict(metadata or {})
    if scan_type and "scanType" not in meta:
        meta["scanType"] = scan_type

    body: dict[str, Any] = {"metadata": meta}
    if pipeline_run_type or (run_type and run_type in _PIPELINE_RUN_TYPES):
        body["runType"] = pipeline_run_type or run_type
    if config:
        body["config"] = config

    for key, value in list(kwargs.items()):
        if value is None:
            continue
        camel = "".join(p.title() if i else p for i, p in enumerate(key.split("_")))
        body[camel] = value

    return body


def normalize_ingest_body(
    tool: str,
    data: Any,
    target: str | None = None,
    metadata: dict[str, Any] | None = None,
    *,
    tool_name: str | None = None,
    analysis_persona: str | None = None,
    callback_url: str | None = None,
) -> dict[str, Any]:
    """Build the POST /pipeline/ingest body (toolFormat, target, content; the API refuses ``tool`` / ``data``).

    Args:
        tool: Tool output format (nessus, sarif, burp, trivy, zap, semgrep, sonarqube, generic_json, generic_csv).
        data: Raw tool output; a dict or list is sent as JSON text.
        target: What was scanned; the API requires a non-empty value, so a missing one becomes ``"unspecified"``.
        metadata: Pipeline metadata.
        tool_name: Human-readable tool name.
        analysis_persona: Persona used for false-positive filtering.
        callback_url: URL to post the results to.

    Returns:
        Request body with camelCase API field names.
    """
    content = data if isinstance(data, str) else json.dumps(data)
    body: dict[str, Any] = {"toolFormat": tool, "target": target or "unspecified", "content": content}
    if metadata:
        body["metadata"] = metadata
    if tool_name:
        body["toolName"] = tool_name
    if analysis_persona:
        body["analysisPersona"] = analysis_persona
    if callback_url:
        body["callbackUrl"] = callback_url
    return body
