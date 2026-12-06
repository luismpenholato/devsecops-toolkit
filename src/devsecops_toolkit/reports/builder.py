from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from devsecops_toolkit import __version__
from devsecops_toolkit.detect.profiles import selected_scanners
from devsecops_toolkit.models import (
    SEVERITY_RANK,
    Component,
    Finding,
    Policy,
    RunStatus,
    ScannerRun,
    Severity,
)
from devsecops_toolkit.policy.evaluator import PolicyDecision
from devsecops_toolkit.reports.dashboard import write_dashboard
from devsecops_toolkit.reports.redaction import markdown_cell, sanitize_data
from devsecops_toolkit.reports.sarif import write_sarif

SCHEMA_VERSION = "1.2.0"

_COMPLETED = {RunStatus.COMPLETED_CLEAN, RunStatus.COMPLETED_WITH_FINDINGS}
_INCOMPLETE = {
    RunStatus.PREREQUISITE_MISSING,
    RunStatus.ERROR,
    RunStatus.SKIPPED_BY_CONFIG,
}

_STATUS_HELP = {
    RunStatus.COMPLETED_CLEAN.value: "finished with a valid report and zero findings",
    RunStatus.COMPLETED_WITH_FINDINGS.value: "finished with a valid report that includes findings",
    RunStatus.NOT_APPLICABLE.value: "no matching components for this scanner (excluded from applicable count)",
    RunStatus.SKIPPED_BY_CONFIG.value: "category disabled by policy (counts as incomplete)",
    RunStatus.PREREQUISITE_MISSING.value: "tool or required inputs missing (counts as incomplete)",
    RunStatus.ERROR.value: "timeout, invalid output, or execution failure (counts as incomplete)",
}


def write_reports(
    *,
    output_dir: Path,
    root: Path,
    components: Sequence[Component],
    runs: Sequence[ScannerRun],
    policy: Policy,
    decision: PolicyDecision,
    commit: str | None,
    project_id: str | None = None,
    branch: str | None = None,
    repository: str | None = None,
    write_html: bool = True,
) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)

    coverage_stats = _coverage_stats(runs)
    grouped = _group_findings(decision.active_findings)
    sorted_findings = _sort_findings(decision.active_findings)
    logical_id = project_id or repository or (root.name or str(root))

    report = {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": datetime.now(UTC).isoformat(),
        "toolkitVersion": __version__,
        "target": {
            "path": str(root),
            "pathDisplay": root.name or str(root),
            "projectId": logical_id,
            "repository": repository or logical_id,
            "branch": branch,
            "commit": commit,
        },
        "policy": policy.to_dict(),
        "decision": {
            "exitCode": decision.exit_code,
            "mode": decision.mode,
            "blocked": decision.blocked,
            "reasons": decision.reasons,
            "outcome": _decision_outcome(decision),
        },
        "coverageStats": coverage_stats,
        "coverageLegend": _STATUS_HELP,
        "components": [c.to_dict() for c in components],
        "profiles": selected_scanners(components),
        "runs": [r.to_dict() for r in runs],
        "findings": [f.to_dict() for f in sorted_findings],
        "suppressedFindings": [f.to_dict() for f in decision.suppressed_findings],
        "groupedFindings": grouped,
        "coverage": _coverage(runs),
    }
    report = sanitize_data(report)

    (output_dir / "report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )

    summary = _render_summary(report, decision, runs, coverage_stats)
    (output_dir / "summary.md").write_text(summary, encoding="utf-8")
    write_sarif(report, output_dir / "report.sarif")

    if write_html:
        write_dashboard(reports=[report], output_dir=output_dir, filename="dashboard.html")

    return report


def _decision_outcome(decision: PolicyDecision) -> str:
    if decision.exit_code == 2:
        return "operational_error"
    if decision.exit_code == 1:
        return "policy_blocked"
    return "policy_passed"


def _coverage(runs: Sequence[ScannerRun]) -> list[dict]:
    return [
        {
            "scanner": r.scanner,
            "category": r.category.value,
            "status": r.status.value,
            "version": r.version,
            "findingCount": len(r.findings),
            "message": r.message,
            "componentResults": r.component_results,
        }
        for r in runs
    ]


def _coverage_stats(runs: Sequence[ScannerRun]) -> dict:
    applicable = [r for r in runs if r.status != RunStatus.NOT_APPLICABLE]
    completed = [r for r in applicable if r.status in _COMPLETED]
    with_findings = [r for r in completed if r.status == RunStatus.COMPLETED_WITH_FINDINGS]
    incomplete = [r for r in applicable if r.status in _INCOMPLETE]
    not_applicable = [r for r in runs if r.status == RunStatus.NOT_APPLICABLE]
    return {
        "applicable": len(applicable),
        "completed": len(completed),
        "completedWithFindings": len(with_findings),
        "incomplete": len(incomplete),
        "notApplicable": len(not_applicable),
        "headline": (
            f"{len(completed)} of {len(applicable)} applicable checks completed"
            f" · {len(with_findings)} with findings"
            f" · {len(incomplete)} incomplete"
            f" · {len(not_applicable)} not applicable"
        ),
    }


def _sort_findings(findings: Sequence[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            -SEVERITY_RANK.get(f.severity, 0),
            f.rule_id or "",
            f.path or "",
            f.package or "",
            f.tool or "",
        ),
    )


def _group_findings(findings: Sequence[Finding]) -> list[dict]:
    """Group identical advisory+package+version+component; keep distinct advisories separate."""
    buckets: dict[tuple, list[Finding]] = defaultdict(list)
    for finding in findings:
        key = (
            finding.rule_id,
            finding.package or "",
            finding.installed_version or "",
            finding.component or "",
        )
        buckets[key].append(finding)

    grouped = []
    for key, items in buckets.items():
        sources = sorted({i.tool for i in items})
        worst = max(items, key=lambda i: SEVERITY_RANK.get(i.severity, 0))
        occurrences = [
            {"path": i.path, "line": i.line, "tool": i.tool}
            for i in items
        ]
        grouped.append(
            {
                "ruleId": key[0],
                "title": worst.title,
                "package": key[1] or None,
                "installedVersion": key[2] or None,
                "component": key[3] or None,
                "severity": worst.severity.value,
                "sources": sources,
                "fixedVersion": next((i.fixed_version for i in items if i.fixed_version), None),
                "remediation": next((i.remediation for i in items if i.remediation), None),
                "count": len(items),
                "occurrences": occurrences,
                "paths": [o["path"] for o in occurrences if o["path"]],
                "lines": [o["line"] for o in occurrences if o["line"] is not None],
            }
        )
    grouped.sort(
        key=lambda g: (
            -SEVERITY_RANK.get(Severity.from_str(g["severity"]), 0),
            g["ruleId"] or "",
            g["package"] or "",
        )
    )
    return grouped


def _render_summary(
    report: dict,
    decision: PolicyDecision,
    runs: Sequence[ScannerRun],
    stats: dict,
) -> str:
    target = report.get("target") or {}
    decision_block = report.get("decision") or {}
    outcome = decision_block.get("outcome") or _decision_outcome(decision)

    lines = [
        "# DevSecOps Toolkit Summary",
        "",
        "## Target",
        "",
        f"- Project: `{markdown_cell(target.get('projectId') or target.get('pathDisplay') or target.get('path'))}`",
        f"- Branch: `{markdown_cell(target.get('branch') or 'n/a')}`",
        f"- Commit: `{markdown_cell(target.get('commit') or 'n/a')}`",
        f"- Toolkit: `{markdown_cell(report.get('toolkitVersion'))}`",
        "",
        "## Policy decision",
        "",
        f"- Outcome: **{markdown_cell(outcome)}**",
        f"- Mode: `{markdown_cell(decision.mode)}`",
        f"- Exit code: `{decision.exit_code}`",
        f"- Reason: {markdown_cell('; '.join(decision.reasons))}",
        "",
        "## Coverage",
        "",
        f"**{markdown_cell(stats['headline'])}**",
        "",
    ]

    if stats["applicable"] > 0 and stats["completed"] == 0:
        lines.extend(
            [
                "> **No applicable checks completed.**",
                "> Absence of findings does not mean the project is clean — scanners were missing, failed, or skipped.",
                "",
            ]
        )

    lines.extend(
        [
            "| Scanner | Category | Status | Findings | Component scope | Notes |",
            "|---|---|---|---:|---|---|",
        ]
    )
    for run in runs:
        scope = _component_scope_cell(run)
        lines.append(
            "| {scanner} | {category} | {status} | {count} | {scope} | {notes} |".format(
                scanner=markdown_cell(run.scanner),
                category=markdown_cell(run.category.value),
                status=markdown_cell(run.status.value),
                count=len(run.findings),
                scope=markdown_cell(scope),
                notes=markdown_cell(run.message or _STATUS_HELP.get(run.status.value, "")),
            )
        )

    lines.extend(
        [
            "",
            "Status meanings: "
            + "; ".join(f"`{k}` = {v}" for k, v in _STATUS_HELP.items()),
            "",
            "## Findings requiring action",
            "",
        ]
    )

    active = report.get("findings") or []
    grouped = report.get("groupedFindings") or []

    if stats["completed"] == 0 and not active:
        lines.append(
            "No completed checks and no findings were collected. "
            "Do not treat this run as a clean security result."
        )
    elif stats["completed"] == 0 and active:
        lines.append(
            "No scanner finished successfully, but partial findings were collected before failure:"
        )
        lines.append("")
        lines.extend(_finding_table(grouped if grouped else active))
    elif not active:
        lines.append("No active findings among completed checks.")
    else:
        lines.extend(_finding_table(grouped if grouped else active))

    incomplete = [r for r in runs if r.status in _INCOMPLETE]
    lines.extend(["", "## Incomplete checks", ""])
    if not incomplete:
        lines.append("None.")
    else:
        for run in incomplete:
            lines.append(
                f"- **{markdown_cell(run.scanner)}** (`{markdown_cell(run.status.value)}`): "
                f"{markdown_cell(run.message or _STATUS_HELP.get(run.status.value, 'n/a'))}"
            )
            for item in run.component_results:
                lines.append(
                    f"  - `{markdown_cell(item.get('path') or item.get('component'))}` → "
                    f"`{markdown_cell(item.get('status'))}` "
                    f"({markdown_cell(item.get('detail'))})"
                )

    lines.append("")
    return "\n".join(lines)


def _component_scope_cell(run: ScannerRun) -> str:
    if not run.component_results:
        return "-"
    parts = []
    for item in run.component_results:
        label = item.get("path") or item.get("component") or "?"
        parts.append(f"{label}:{item.get('status')}")
    return "; ".join(parts)


def _finding_table(rows: list[dict]) -> list[str]:
    lines = [
        "| Severity | Title | Rule / Advisory | Location | Component | Sources | Fix |",
        "|---|---|---|---|---|---|---|",
    ]
    for item in rows:
        if "sources" in item:
            loc = _location_from_group(item)
            sources = ", ".join(item.get("sources") or [])
            rule = item.get("ruleId")
            title = item.get("title") or rule
            severity = item.get("severity")
            component = item.get("component")
            fix = item.get("fixedVersion") or "-"
        else:
            loc = _location_from_finding(item)
            sources = item.get("tool") or "-"
            rule = item.get("rule_id")
            title = item.get("title") or rule
            severity = item.get("severity")
            component = item.get("component")
            fix = item.get("fixed_version") or "-"
        lines.append(
            "| {sev} | {title} | {rule} | {loc} | {comp} | {src} | {fix} |".format(
                sev=markdown_cell(severity),
                title=markdown_cell(title),
                rule=markdown_cell(rule),
                loc=markdown_cell(loc),
                comp=markdown_cell(component or "-"),
                src=markdown_cell(sources),
                fix=markdown_cell(fix),
            )
        )
    return lines


def _location_from_finding(item: dict) -> str:
    if item.get("package"):
        version = item.get("installed_version")
        return f"{item['package']}@{version}" if version else str(item["package"])
    path = item.get("path") or "-"
    line = item.get("line")
    return f"{path}:{line}" if line is not None else str(path)


def _location_from_group(item: dict) -> str:
    if item.get("package"):
        version = item.get("installedVersion")
        return f"{item['package']}@{version}" if version else str(item["package"])
    occurrences = item.get("occurrences") or []
    if occurrences:
        first = occurrences[0]
        path = first.get("path") or "-"
        line = first.get("line")
        suffix = f" (+{len(occurrences) - 1} more)" if len(occurrences) > 1 else ""
        return (f"{path}:{line}" if line is not None else str(path)) + suffix
    paths = item.get("paths") or []
    if paths:
        return str(paths[0])
    return str(item.get("component") or "-")
