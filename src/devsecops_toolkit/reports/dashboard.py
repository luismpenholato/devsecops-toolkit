from __future__ import annotations

import json
from html import escape
from importlib import resources
from pathlib import Path
from typing import Any

from devsecops_toolkit.models import RunStatus
from devsecops_toolkit.reports.redaction import sanitize_data

_COMPLETED = {RunStatus.COMPLETED_CLEAN.value, RunStatus.COMPLETED_WITH_FINDINGS.value}
_INCOMPLETE = {
    RunStatus.PREREQUISITE_MISSING.value,
    RunStatus.ERROR.value,
    RunStatus.SKIPPED_BY_CONFIG.value,
}

_DATA_MARKER = "__TOOLKIT_DASHBOARD_DATA__"


def load_reports(input_path: Path) -> list[dict[str, Any]]:
    """Load one report.json or all report.json files under a directory."""
    path = input_path.resolve()
    if path.is_file():
        if path.name != "report.json" and path.suffix.lower() != ".json":
            raise ValueError(f"expected report.json, got {path}")
        return [_read_report(path)]
    if not path.is_dir():
        raise FileNotFoundError(path)
    reports: list[dict[str, Any]] = []
    for candidate in sorted(path.rglob("report.json")):
        reports.append(_read_report(candidate))
    if not reports:
        raise ValueError(f"no report.json found under {path}")
    return reports


def write_dashboard(
    *,
    reports: list[dict[str, Any]],
    output_dir: Path,
    filename: str = "dashboard.html",
) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    payload = build_dashboard_payload(reports)
    html = render_dashboard_html(payload)
    target = output_dir / filename
    target.write_text(html, encoding="utf-8")
    return target


def build_dashboard_payload(reports: list[dict[str, Any]]) -> dict[str, Any]:
    runs: list[dict[str, Any]] = []
    for index, report in enumerate(reports):
        sanitized = sanitize_data(report)
        target = sanitized.get("target") or {}
        decision = sanitized.get("decision") or {}
        stats = sanitized.get("coverageStats") or {}
        findings = sanitized.get("findings") or []
        grouped = sanitized.get("groupedFindings") or []
        coverage = sanitized.get("coverage") or sanitized.get("runs") or []
        project_id = (
            target.get("projectId")
            or target.get("repository")
            or target.get("pathDisplay")
            or f"project-{index + 1}"
        )
        branch = target.get("branch") or "unknown"
        commit = target.get("commit") or "n/a"
        run_id = f"{project_id}|{branch}|{commit}|{sanitized.get('generatedAt') or index}"
        severity_counts = _severity_counts(findings)
        suppressed = sanitized.get("suppressedFindings") or []
        runs.append(
            {
                "id": run_id,
                "projectId": project_id,
                "branch": branch,
                "commit": commit,
                "generatedAt": sanitized.get("generatedAt"),
                "toolkitVersion": sanitized.get("toolkitVersion"),
                "pathDisplay": target.get("pathDisplay"),
                "decision": decision,
                "coverageStats": stats,
                "severityCounts": severity_counts,
                "scopePolicy": {k: v for k, v in (sanitized.get("policy") or {}).items() if k != "source_path"},
                "findings": [_normalize_finding(f) for f in findings],
                "suppressedCount": len(suppressed),
                "profiles": sanitized.get("profiles") or {},
                "groupedFindings": grouped,
                "coverage": coverage,
                "incomplete": _incomplete(coverage),
                "completeCoverage": bool(stats.get("applicable", 0))
                and int(stats.get("completed") or 0) == int(stats.get("applicable") or 0),
            }
        )

    projects = sorted({r["projectId"] for r in runs})
    return {
        "schemaVersion": "1.0.0",
        "mode": "aggregate" if len(runs) > 1 else "single",
        "projects": projects,
        "runs": runs,
        "comparisons": _build_comparisons(runs),
        "trend": _build_trend(runs),
    }


def render_dashboard_html(payload: dict[str, Any]) -> str:
    template = (
        resources.files("devsecops_toolkit.reports")
        .joinpath("templates/dashboard.html")
        .read_text(encoding="utf-8")
    )
    encoded = json.dumps(payload, ensure_ascii=False).replace("<", "\\u003c")
    if _DATA_MARKER not in template:
        raise RuntimeError("dashboard template missing data marker")
    return template.replace(_DATA_MARKER, encoded)


def _read_report(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"report root must be an object: {path}")
    data.setdefault("_sourcePath", str(path))
    return data


def _severity_counts(findings: list[dict]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "unknown": 0}
    for finding in findings:
        key = str(finding.get("severity") or "unknown").lower()
        counts[key] = counts.get(key, 0) + 1
    return counts


def _normalize_finding(finding: dict) -> dict:
    occurrences = finding.get("occurrences")
    if not occurrences:
        occurrences = [{"path": finding.get("path"), "line": finding.get("line"), "tool": finding.get("tool")}]
    return {
        "title": finding.get("title") or finding.get("rule_id") or finding.get("ruleId"),
        "ruleId": finding.get("rule_id") or finding.get("ruleId"),
        "severity": finding.get("severity"),
        "tool": finding.get("tool"),
        "category": finding.get("category"),
        "component": finding.get("component"),
        "package": finding.get("package"),
        "installedVersion": finding.get("installed_version") or finding.get("installedVersion"),
        "fixedVersion": finding.get("fixed_version") or finding.get("fixedVersion"),
        "path": finding.get("path"),
        "line": finding.get("line"),
        "message": finding.get("message"),
        "remediation": finding.get("remediation"),
        "fingerprint": finding.get("fingerprint"),
        "confidence": finding.get("confidence"),
        "occurrences": occurrences,
        "sources": finding.get("sources") or ([finding.get("tool")] if finding.get("tool") else []),
    }


def _incomplete(coverage: list[dict]) -> list[dict]:
    rows = []
    for item in coverage:
        status = item.get("status")
        if status in _INCOMPLETE:
            rows.append(
                {
                    "scanner": item.get("scanner"),
                    "status": status,
                    "message": item.get("message"),
                    "category": item.get("category"),
                }
            )
    return rows


def _build_comparisons(runs: list[dict]) -> list[dict]:
    previous = {}
    comparisons = []
    for current in sorted(runs, key=lambda run: run.get("generatedAt") or ""):
        key = (current["projectId"], current["branch"])
        baseline = previous.get(key)
        previous[key] = current
        row = {
            "projectId": key[0], "branch": key[1], "currentId": current["id"],
            "baselineId": baseline["id"] if baseline else None,
            "status": "current_only", "message": "No previous execution on this branch.",
            "added": [], "removed": [], "unchanged": [],
        }
        comparisons.append(row)
        if baseline is None:
            continue
        if (key[1] == "unknown" or not baseline["completeCoverage"] or not current["completeCoverage"]
                or baseline["scopePolicy"] != current["scopePolicy"]
                or _scanner_scope(baseline) != _scanner_scope(current)):
            row.update(status="incomplete_comparison", message="Coverage, policy or branch prevents comparison.")
            continue
        old = {f.get("fingerprint") or _fallback_id(f) for f in baseline["findings"]}
        new = {f.get("fingerprint") or _fallback_id(f) for f in current["findings"]}
        row.update(status="comparable", message="Compared with the previous execution on this branch.",
                   added=sorted(new - old), removed=sorted(old - new), unchanged=sorted(old & new))
    return comparisons


def _scanner_scope(run: dict) -> set[tuple]:
    return {(item.get("scanner"), item.get("version")) for item in run["coverage"]
            if item.get("status") != "not_applicable"}


def _fallback_id(finding: dict) -> str:
    return "|".join(
        str(finding.get(k) or "")
        for k in ("ruleId", "package", "path", "line", "component", "tool")
    )


def _build_trend(runs: list[dict]) -> list[dict]:
    return [
        {
            "projectId": run["projectId"],
            "branch": run["branch"],
            "generatedAt": run.get("generatedAt"),
            "critical": run["severityCounts"].get("critical", 0),
            "high": run["severityCounts"].get("high", 0),
            "medium": run["severityCounts"].get("medium", 0),
            "low": run["severityCounts"].get("low", 0),
            "suppressed": run.get("suppressedCount", 0),
        }
        for run in sorted(runs, key=lambda item: item.get("generatedAt") or "")
    ]


def html_escape(value: Any) -> str:
    return escape("" if value is None else str(value), quote=True)
