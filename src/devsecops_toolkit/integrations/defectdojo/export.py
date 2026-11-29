from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from devsecops_toolkit.reports.redaction import sanitize_data

_DOJO_SEVERITY = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
    "unknown": "Info",
}


def export_generic_findings(
    report: dict[str, Any] | Path,
    *,
    output: Path | None = None,
    report_type: str = "DevSecOps Toolkit",
) -> dict[str, Any]:
    """Convert toolkit report.json into DefectDojo Generic Findings Import JSON."""
    data = _load(report)
    data = sanitize_data(data)
    target = data.get("target") or {}
    findings_out: list[dict[str, Any]] = []
    seen_uids: set[str] = set()

    for finding in data.get("findings") or []:
        identity = [_unique_id(finding, target), target.get("projectId"), target.get("branch"),
                    finding.get("tool"), finding.get("rule_id"), finding.get("component"),
                    finding.get("package"), finding.get("path"), finding.get("line")]
        uid = hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode()).hexdigest()
        if uid in seen_uids:
            continue
        seen_uids.add(uid)
        severity = _DOJO_SEVERITY.get(str(finding.get("severity") or "unknown").lower(), "Info")
        title = str(finding.get("title") or finding.get("rule_id") or "Finding")[:511]
        description = _description(finding, target)
        item: dict[str, Any] = {
            "title": title,
            "severity": severity,
            "description": description,
            "vuln_id_from_tool": str(finding.get("rule_id") or "")[:500] or None,
            "unique_id_from_tool": uid[:500],
            "file_path": finding.get("path"),
            "line": finding.get("line"),
            "component_name": finding.get("package") or finding.get("component"),
            "component_version": finding.get("installed_version"),
            "mitigation": finding.get("remediation"),
            "static_finding": finding.get("category") != "runtime",
            "dynamic_finding": finding.get("category") == "runtime",
            "active": True,
            "verified": False,
            "false_p": False,
            "duplicate": False,
            "out_of_scope": False,
            "service": target.get("projectId") or target.get("pathDisplay"),
        }
        findings_out.append({k: v for k, v in item.items() if v is not None})

    payload = {
        "type": report_type,
        "version": str(data.get("toolkitVersion") or ""),
        "description": (
            f"Toolkit scan for {target.get('projectId') or target.get('pathDisplay')}"
            f" branch={target.get('branch') or 'n/a'}"
            f" commit={target.get('commit') or 'n/a'}"
        ),
        "findings": findings_out,
    }
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return payload


def _load(report: dict[str, Any] | Path) -> dict[str, Any]:
    if isinstance(report, Path):
        data = json.loads(report.read_text(encoding="utf-8"))
    else:
        data = report
    if not isinstance(data, dict):
        raise ValueError("report must be a JSON object")
    return data


def _unique_id(finding: dict[str, Any], target: dict[str, Any]) -> str:
    """Stable identity without commit/timestamp/absolute agent path."""
    fingerprint = finding.get("fingerprint")
    if fingerprint:
        return str(fingerprint)
    return "|".join(
        [
            str(finding.get("tool") or ""),
            str(finding.get("rule_id") or ""),
            str(finding.get("package") or ""),
            str(finding.get("path") or ""),
            str(finding.get("line") if finding.get("line") is not None else ""),
            str(finding.get("component") or ""),
            str(target.get("projectId") or ""),
        ]
    )


def _description(finding: dict[str, Any], target: dict[str, Any]) -> str:
    parts = [
        f"Title: {finding.get('title')}",
        f"Rule/Advisory: {finding.get('rule_id')}",
        f"Scanner: {finding.get('tool')}",
        f"Category: {finding.get('category')}",
        f"Component: {finding.get('component')}",
        f"Package: {finding.get('package')}@{finding.get('installed_version')}",
        f"Fixed version: {finding.get('fixed_version') or 'n/a'}",
        f"Path: {finding.get('path')}",
        f"Line: {finding.get('line')}",
        f"Project: {target.get('projectId') or target.get('pathDisplay')}",
        f"Branch: {target.get('branch')}",
        "",
        str(finding.get("message") or ""),
    ]
    return "\n".join(parts)
