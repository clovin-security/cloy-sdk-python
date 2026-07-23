"""
Output formatters for Cloy pipeline scan results.

Transforms scan results into platform-specific formats including Markdown,
Slack Blocks, Jira Wiki markup, SARIF, CSV, and HTML reports. Ported from
``@cloy/sdk`` ``formatters.ts``.

Usage:
    from cloy.formatters import to_markdown, to_csv, sort_by_severity
    md = to_markdown(result)

Note:
    Duration values are expected in milliseconds (matching the Pipeline API).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

Severity = str

SEVERITY_EMOJI: dict[str, str] = {
    "critical": "\U0001f534",
    "high": "\U0001f7e0",
    "medium": "\U0001f7e1",
    "low": "\U0001f535",
    "info": "\u26aa",
}

SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


@dataclass
class PipelineRunResult:
    """Normalized pipeline run payload for formatters.

    Attributes:
        run_id: Unique run identifier.
        status: Final run status.
        persona: Agent persona used for the scan.
        target: Scan target URL or identifier.
        findings: List of findings.
        summary: Severity summary dict.
        duration: Run duration in milliseconds.
        completed_at: Optional ISO 8601 completion timestamp.
    """

    run_id: str
    status: str
    persona: str
    target: str
    findings: list[Any]
    summary: dict[str, Any]
    duration: int
    completed_at: Optional[str] = None


def from_run_result(
    result: Any,
    *,
    persona: str = "",
    target: str = "",
) -> PipelineRunResult:
    """Convert a ``RunResult`` into a ``PipelineRunResult`` for formatters.

    Args:
        result: Pipeline run result from ``CloyClient.get_run_results``.
        persona: Agent persona (uses ``summary.persona`` when empty).
        target: Scan target (uses ``summary.target`` when empty).

    Returns:
        Normalized ``PipelineRunResult``.
    """
    summary = result.summary or {}
    return PipelineRunResult(
        run_id=result.run_id,
        status=result.status,
        persona=persona or str(summary.get("persona", "")),
        target=target or str(summary.get("target", "")),
        findings=result.findings,
        summary=summary,
        duration=result.duration,
        completed_at=result.completed_at,
    )


def _finding_location(finding: Any) -> Optional[str]:
    if isinstance(finding, dict):
        return finding.get("location") or finding.get("url")
    return getattr(finding, "location", None) or getattr(finding, "url", None)


def _finding_cwe_id(finding: Any) -> Optional[str]:
    if isinstance(finding, dict):
        if finding.get("cweId"):
            return str(finding["cweId"])
        cve = finding.get("cve") or []
        return str(cve[0]) if cve else None
    cwe = getattr(finding, "cwe_id", None) or getattr(finding, "cweId", None)
    if cwe:
        return str(cwe)
    cve = getattr(finding, "cve", None) or []
    return str(cve[0]) if cve else None


def _finding_cvss(finding: Any) -> Optional[float]:
    if isinstance(finding, dict):
        return finding.get("cvssScore") or finding.get("cvss")
    return getattr(finding, "cvss_score", None) or getattr(finding, "cvss", None)


def _field(finding: Any, name: str, default: str = "") -> str:
    if isinstance(finding, dict):
        return str(finding.get(name, default) or default)
    return str(getattr(finding, name, default) or default)


def sort_by_severity(findings: list[Any]) -> list[Any]:
    """Sort findings by severity (critical → info).

    Args:
        findings: Findings to sort (not mutated).

    Returns:
        New list sorted by descending severity.

    Example:
        >>> sorted_findings = sort_by_severity(run.findings)
    """
    return sorted(findings, key=lambda f: SEVERITY_ORDER.get(_field(f, "severity", "info"), 5))


def to_markdown(result: PipelineRunResult) -> str:
    """Format scan results as a Markdown report.

    Suitable for GitHub/GitLab comments, PR descriptions, and READMEs.

    Args:
        result: Pipeline run result to format.

    Returns:
        Markdown string.

    Example:
        >>> md = to_markdown(from_run_result(run, persona="pentester", target="https://example.com"))
    """
    summary = result.summary
    sorted_findings = sort_by_severity(result.findings)
    duration_secs = round(result.duration / 1000)

    lines: list[str] = [
        "## \U0001f6e1\ufe0f Clovin Security Scan Results",
        "",
        "| Field | Value |",
        "|-------|-------|",
        f"| **Agent** | {result.persona} |",
        f"| **Target** | `{result.target}` |",
        f"| **Duration** | {duration_secs}s |",
        (
            f"| **Findings** | {summary.get('total', 0)} "
            f"({summary.get('critical', 0)} critical, {summary.get('high', 0)} high, "
            f"{summary.get('medium', 0)} medium, {summary.get('low', 0)} low) |"
        ),
        "",
    ]

    if (summary.get("critical", 0) or 0) > 0 or (summary.get("high", 0) or 0) > 0:
        critical_high = (summary.get("critical", 0) or 0) + (summary.get("high", 0) or 0)
        lines.extend([
            f"> \u26a0\ufe0f **{critical_high} critical/high severity findings require immediate attention**",
            "",
        ])

    if not sorted_findings:
        lines.append("\u2705 No security findings detected.")
        return "\n".join(lines)

    lines.extend(["### Findings", "", "| Severity | Title | Type | Location |", "|----------|-------|------|----------|"])

    for finding in sorted_findings:
        emoji = SEVERITY_EMOJI.get(_field(finding, "severity"), "")
        loc = _finding_location(finding)
        loc_cell = f"`{loc}`" if loc else "\u2014"
        severity = _field(finding, "severity").upper()
        lines.append(
            f"| {emoji} {severity} | {_field(finding, 'title')} | {_field(finding, 'type')} | {loc_cell} |"
        )

    lines.append("")

    important = [f for f in sorted_findings if _field(f, "severity") in ("critical", "high")]
    if important:
        lines.extend(["### Details", ""])
        for finding in important:
            emoji = SEVERITY_EMOJI.get(_field(finding, "severity"), "")
            severity = _field(finding, "severity").upper()
            lines.extend([
                "<details>",
                f"<summary>{emoji} <strong>{_field(finding, 'title')}</strong> ({severity})</summary>",
                "",
                _field(finding, "description") or "No description provided.",
                "",
            ])
            remediation = _field(finding, "remediation")
            if remediation:
                lines.extend([f"**Remediation:** {remediation}", ""])
            cwe_id = _finding_cwe_id(finding)
            if cwe_id:
                lines.extend([f"**CWE:** {cwe_id}", ""])
            lines.extend(["</details>", ""])

    lines.extend([
        "---",
        "*Powered by [Clovin Security](https://www.clovinsec.com) \u2014 AI-powered security agents*",
    ])
    return "\n".join(lines)


def to_slack_blocks(result: PipelineRunResult) -> list[dict[str, Any]]:
    """Format scan results as Slack Block Kit blocks.

    Args:
        result: Pipeline run result to format.

    Returns:
        List of Slack Block Kit block dicts.

    Example:
        >>> blocks = to_slack_blocks(from_run_result(run))
    """
    summary = result.summary
    duration_secs = round(result.duration / 1000)
    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": "\U0001f6e1\ufe0f Clovin Security Scan Complete",
                "emoji": True,
            },
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": "\n".join([
                    f"*Agent:* {result.persona}",
                    f"*Target:* `{result.target}`",
                    f"*Duration:* {duration_secs}s",
                    f"*Findings:* {summary.get('total', 0)} total",
                ]),
            },
        },
        {
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": "  |  ".join([
                    f"\U0001f534 Critical: {summary.get('critical', 0)}",
                    f"\U0001f7e0 High: {summary.get('high', 0)}",
                    f"\U0001f7e1 Medium: {summary.get('medium', 0)}",
                    f"\U0001f535 Low: {summary.get('low', 0)}",
                ]),
            }],
        },
        {"type": "divider"},
    ]

    top = sort_by_severity(result.findings)[:5]
    for finding in top:
        emoji = SEVERITY_EMOJI.get(_field(finding, "severity"), "")
        desc = _field(finding, "description")[:200] or "No description"
        blocks.append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"{emoji} *{_field(finding, 'title')}*\n{desc}"},
        })

    if len(result.findings) > 5:
        blocks.append({
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": f"_+ {len(result.findings) - 5} more findings. View full report in Cloy dashboard._",
            }],
        })

    return blocks


def to_jira_description(finding: Any) -> str:
    """Format a single finding as Jira Wiki markup.

    Args:
        finding: Finding to format.

    Returns:
        Jira Wiki markup string.

    Example:
        >>> description = to_jira_description(findings[0])
    """
    lines = [
        f"h3. {_field(finding, 'title')}",
        "",
        f"*Severity:* {_field(finding, 'severity').upper()}",
        f"*Type:* {_field(finding, 'type')}",
    ]
    location = _finding_location(finding)
    if location:
        lines.append(f"*Location:* {{{{{location}}}}}")
    cwe_id = _finding_cwe_id(finding)
    if cwe_id:
        lines.append(f"*CWE:* {cwe_id}")
    cvss = _finding_cvss(finding)
    if cvss is not None:
        lines.append(f"*CVSS:* {cvss}")

    lines.extend(["", "h4. Description", _field(finding, "description") or "No description provided."])

    evidence = _field(finding, "evidence")
    if evidence:
        lines.extend(["", "h4. Evidence", "{code}", evidence[:2000], "{code}"])

    remediation = _field(finding, "remediation")
    if remediation:
        lines.extend(["", "h4. Remediation", remediation])

    lines.extend(["", "----", "_Created by Clovin Security_"])
    return "\n".join(lines)


def _sarif_level(severity: str) -> str:
    if severity in ("critical", "high"):
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def to_sarif(result: PipelineRunResult) -> dict[str, Any]:
    """Format scan results as a SARIF 2.1 report.

    Args:
        result: Pipeline run result to format.

    Returns:
        SARIF 2.1.0 document dict.

    Example:
        >>> sarif = to_sarif(from_run_result(run))
    """
    rules = []
    for finding in result.findings:
        rule: dict[str, Any] = {
            "id": _field(finding, "type"),
            "shortDescription": {"text": _field(finding, "title")},
            "fullDescription": {"text": _field(finding, "description")},
            "properties": {"severity": _field(finding, "severity")},
        }
        remediation = _field(finding, "remediation")
        if remediation:
            rule["help"] = {"text": remediation}
        cwe_id = _finding_cwe_id(finding)
        if cwe_id:
            rule["properties"]["cwe"] = cwe_id
        rules.append(rule)

    results = []
    for finding in result.findings:
        location = _finding_location(finding)
        entry: dict[str, Any] = {
            "ruleId": _field(finding, "type"),
            "level": _sarif_level(_field(finding, "severity")),
            "message": {"text": _field(finding, "description") or _field(finding, "title")},
            "locations": (
                [{"physicalLocation": {"artifactLocation": {"uri": location}}}]
                if location else []
            ),
        }
        results.append(entry)

    return {
        "$schema": (
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
            "sarif-2.1/schema/sarif-schema-2.1.0.json"
        ),
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": f"cloy-{result.persona}",
                    "version": "1.0.0",
                    "informationUri": "https://www.clovinsec.com",
                    "rules": rules,
                },
            },
            "results": results,
        }],
    }


def _csv_escape(value: str) -> str:
    return f'"{value.replace(chr(34), chr(34) + chr(34))}"'


def to_csv(result: PipelineRunResult) -> str:
    """Format scan results as CSV.

    Args:
        result: Pipeline run result to format.

    Returns:
        CSV string with headers and finding rows.

    Example:
        >>> csv_text = to_csv(from_run_result(run))
    """
    headers = [
        "id", "severity", "type", "title", "description",
        "location", "cweId", "cvssScore", "remediation",
    ]
    rows: list[str] = []
    for finding in result.findings:
        location = _finding_location(finding) or ""
        cwe_id = _finding_cwe_id(finding) or ""
        cvss = _finding_cvss(finding)
        cvss_str = "" if cvss is None else str(cvss)
        rows.append(",".join([
            _field(finding, "id"),
            _field(finding, "severity"),
            _field(finding, "type"),
            _csv_escape(_field(finding, "title")),
            _csv_escape(_field(finding, "description")),
            location,
            cwe_id,
            cvss_str,
            _csv_escape(_field(finding, "remediation")),
        ]))
    return "\n".join([",".join(headers), *rows])


def _escape_html(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def to_html(result: PipelineRunResult) -> str:
    """Format scan results as a standalone HTML report.

    Args:
        result: Pipeline run result to format.

    Returns:
        Complete HTML document string.

    Example:
        >>> html = to_html(from_run_result(run))
    """
    summary = result.summary
    sorted_findings = sort_by_severity(result.findings)
    duration_secs = round(result.duration / 1000)
    severity_color = {
        "critical": "#dc3545",
        "high": "#fd7e14",
        "medium": "#ffc107",
        "low": "#0d6efd",
        "info": "#6c757d",
    }

    row_lines = []
    for finding in sorted_findings:
        sev = _field(finding, "severity")
        color = severity_color.get(sev, "#6c757d")
        location = _finding_location(finding)
        cwe_id = _finding_cwe_id(finding) or "\u2014"
        cvss = _finding_cvss(finding)
        cvss_cell = "\u2014" if cvss is None else str(cvss)
        loc_cell = _escape_html(location) if location else "\u2014"
        row_lines.append(
            f"""            <tr>
              <td><span style="display:inline-block;width:10px;height:10px;border-radius:50%;background:{color};margin-right:6px"></span>{sev.upper()}</td>
              <td>{_escape_html(_field(finding, 'title'))}</td>
              <td>{_escape_html(_field(finding, 'type'))}</td>
              <td>{loc_cell}</td>
              <td>{cwe_id}</td>
              <td>{cvss_cell}</td>
            </tr>"""
        )
    rows = "\n".join(row_lines)

    table_html = ""
    if sorted_findings:
        table_html = f"""
    <table>
      <thead><tr><th>Severity</th><th>Title</th><th>Type</th><th>Location</th><th>CWE</th><th>CVSS</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>"""
    else:
        table_html = "<p>\u2705 No security findings detected.</p>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Clovin Security Scan Results</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 0; padding: 24px; background: #f8f9fa; color: #212529; }}
    .container {{ max-width: 1200px; margin: 0 auto; background: #fff; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); padding: 24px; }}
    h1 {{ margin: 0 0 24px; font-size: 1.5rem; }}
    .summary {{ display: flex; gap: 16px; margin-bottom: 24px; flex-wrap: wrap; }}
    .summary-item {{ padding: 16px; border-radius: 6px; flex: 1; min-width: 100px; text-align: center; }}
    .summary-item .count {{ font-size: 2rem; font-weight: 700; }}
    .summary-item .label {{ font-size: 0.875rem; opacity: 0.8; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th {{ text-align: left; padding: 8px 12px; border-bottom: 2px solid #dee2e6; font-weight: 600; }}
    td {{ padding: 8px 12px; border-bottom: 1px solid #dee2e6; }}
    .footer {{ margin-top: 24px; font-size: 0.8rem; color: #6c757d; text-align: center; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>\U0001f6e1\ufe0f Clovin Security Scan Results</h1>
    <p><strong>Agent:</strong> {_escape_html(result.persona)} | <strong>Target:</strong> <code>{_escape_html(result.target)}</code> | <strong>Duration:</strong> {duration_secs}s</p>
    <div class="summary">
      <div class="summary-item" style="background:#f8f9fa"><div class="count">{summary.get('total', 0)}</div><div class="label">Total Findings</div></div>
      <div class="summary-item" style="background:#dc354515"><div class="count" style="color:#dc3545">{summary.get('critical', 0)}</div><div class="label">Critical</div></div>
      <div class="summary-item" style="background:#fd7e1415"><div class="count" style="color:#fd7e14">{summary.get('high', 0)}</div><div class="label">High</div></div>
      <div class="summary-item" style="background:#ffc10715"><div class="count" style="color:#856404">{summary.get('medium', 0)}</div><div class="label">Medium</div></div>
      <div class="summary-item" style="background:#0d6efd15"><div class="count" style="color:#0d6efd">{summary.get('low', 0)}</div><div class="label">Low</div></div>
    </div>
    {table_html}
    <div class="footer">Powered by Clovin Security \u2014 AI-powered security agents</div>
  </div>
</body>
</html>"""
