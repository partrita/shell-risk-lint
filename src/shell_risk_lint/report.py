"""Text, JSON and Markdown renderers for shell-risk-lint reports."""

from __future__ import annotations

import json
from dataclasses import dataclass

from . import __version__
from .engine import Finding, Summary
from .rules import RULES, Rule, severity_rank
from .secrets import mask_secrets


@dataclass(frozen=True)
class ScanReport:
    """Everything a renderer needs for one scan or cmd run."""

    mode: str
    targets: list[str]
    threshold: str
    passed: bool
    summary: Summary
    findings: list[Finding]
    failing: list[Finding]


def _group_by_file(findings: list[Finding]) -> list[tuple[str, list[Finding]]]:
    groups: list[tuple[str, list[Finding]]] = []
    for finding in findings:
        if not groups or groups[-1][0] != finding.file:
            groups.append((finding.file, [finding]))
        else:
            groups[-1][1].append(finding)
    return groups


def _severity_counts(summary: Summary) -> str:
    by = summary.by_severity
    return f"high {by.get('high', 0)}, medium {by.get('medium', 0)}, low {by.get('low', 0)}"


def render_text(report: ScanReport) -> str:
    lines: list[str] = []
    lines.append(f"shell-risk-lint {__version__} — {report.mode}")
    lines.append(f"targets: {', '.join(report.targets)}")
    lines.append("")

    for label, findings in _group_by_file(report.findings):
        lines.append(label)
        for finding in findings:
            location = f"L{finding.line}:{finding.column}"
            lines.append(
                f"  {location:<9} {finding.rule.severity.upper():<8} {finding.rule.id}  {finding.message}"
            )
            lines.append(f"  {'':<9} | {finding.snippet}")
        lines.append("")

    if not report.findings:
        lines.append("No findings.")
        lines.append("")

    summary = report.summary
    lines.append("Summary")
    lines.append(f"  files scanned : {summary.files_scanned}")
    lines.append(f"  findings      : {summary.findings} ({_severity_counts(summary)})")
    lines.append(
        f"  suppressed    : {summary.suppressed} (inline ignore directive)"
        if summary.suppressed
        else "  suppressed    : 0"
    )
    lines.append(f"  threshold     : {report.threshold} (--fail-on)")
    if report.passed:
        lines.append(f"Result: PASS — no findings at or above '{report.threshold}'")
    else:
        lines.append(
            f"Result: FAIL — {len(report.failing)} finding(s) at or above '{report.threshold}'"
        )
    return "\n".join(lines) + "\n"


def _md_code(text: str) -> str:
    if "`" in text:
        return f"`` {text} ``"
    return f"`{text}`"


def _md_cell(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def render_markdown(report: ScanReport) -> str:
    lines: list[str] = []
    lines.append("# shell-risk-lint report")
    lines.append("")
    lines.append(f"- **Mode:** `{report.mode}`")
    lines.append(f"- **Targets:** {', '.join(_md_code(t) for t in report.targets)}")
    lines.append(f"- **Threshold:** `{report.threshold}`")
    if report.passed:
        lines.append(f"- **Result:** **PASS** — no findings at or above `{report.threshold}`")
    else:
        lines.append(
            f"- **Result:** **FAIL** — {len(report.failing)} finding(s) at or above `{report.threshold}`"
        )
    lines.append("")

    if not report.findings:
        lines.append("No findings.")
        lines.append("")
    else:
        for label, findings in _group_by_file(report.findings):
            lines.append(f"## `{label}`")
            lines.append("")
            lines.append("| Severity | Rule | Location | Finding | Snippet |")
            lines.append("| --- | --- | --- | --- | --- |")
            for finding in findings:
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            finding.rule.severity.upper(),
                            f"`{finding.rule.id}`",
                            f"L{finding.line}:{finding.column}",
                            _md_cell(finding.message),
                            _md_cell(_md_code(finding.snippet)),
                        ]
                    )
                    + " |"
                )
            lines.append("")

        seen: list[Rule] = []
        for finding in report.findings:
            if finding.rule not in seen:
                seen.append(finding.rule)
        lines.append("## How to fix")
        lines.append("")
        for rule in seen:
            lines.append(f"- **`{rule.id}` {rule.name} ({rule.severity})** — {rule.suggestion}")
        lines.append("")

    summary = report.summary
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Files scanned: {summary.files_scanned}")
    lines.append(f"- Findings: {summary.findings} ({_severity_counts(summary)})")
    lines.append(f"- Suppressed: {summary.suppressed}")
    return "\n".join(lines) + "\n"


def render_json(report: ScanReport) -> str:
    data = {
        "tool": "shell-risk-lint",
        "version": __version__,
        "mode": report.mode,
        "targets": report.targets,
        "threshold": report.threshold,
        "passed": report.passed,
        "summary": report.summary.to_dict(),
        "findings": [finding.to_dict() for finding in report.findings],
    }
    return json.dumps(data, ensure_ascii=False, indent=2) + "\n"


def render_report(report: ScanReport, fmt: str) -> str:
    if fmt == "text":
        return render_text(report)
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "json":
        return render_json(report)
    raise ValueError(f"unknown format: {fmt}")


def _rule_to_dict(rule: Rule) -> dict[str, str]:
    return {
        "id": rule.id,
        "name": rule.name,
        "severity": rule.severity,
        "title": rule.title,
        "description": rule.description,
        "suggestion": rule.suggestion,
    }


def render_rules(fmt: str) -> str:
    if fmt == "json":
        payload = {
            "tool": "shell-risk-lint",
            "version": __version__,
            "count": len(RULES),
            "rules": [_rule_to_dict(rule) for rule in RULES],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"

    if fmt == "markdown":
        lines = ["# shell-risk-lint rules", "", "| ID | Severity | Name | Title |", "| --- | --- | --- | --- |"]
        for rule in RULES:
            lines.append(f"| `{rule.id}` | {rule.severity.upper()} | `{rule.name}` | {_md_cell(rule.title)} |")
        lines.append("")
        for rule in RULES:
            lines.append(f"- **`{rule.id}` {rule.name} (`{rule.severity}`)** — {rule.title}. {rule.description} *Fix:* {rule.suggestion}")
        return "\n".join(lines) + "\n"

    by = {"high": 0, "medium": 0, "low": 0}
    for rule in RULES:
        by[rule.severity] += 1
    lines = [
        f"shell-risk-lint {__version__} — {len(RULES)} rules (high {by['high']}, medium {by['medium']}, low {by['low']})",
        "",
    ]
    for rule in RULES:
        lines.append(f"{rule.id}  {rule.severity.upper():<7} {rule.name}")
        lines.append(f"  title      : {rule.title}")
        lines.append(f"  detects    : {mask_secrets(rule.description)}")
        lines.append(f"  suggestion : {mask_secrets(rule.suggestion)}")
        lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def sort_rules_for_display() -> list[Rule]:
    return sorted(RULES, key=lambda rule: (-severity_rank(rule.severity), rule.id))
