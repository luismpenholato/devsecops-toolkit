from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def write_sarif(report: dict[str, Any], output: Path) -> Path:
    """Write active toolkit findings as SARIF 2.1.0."""
    runs = []
    results = []
    rules: dict[str, dict[str, str]] = {}
    for finding in report.get("findings") or []:
        rule_id = str(finding.get("rule_id") or finding.get("ruleId") or "unknown")
        rules.setdefault(rule_id, {"id": rule_id, "name": str(finding.get("title") or rule_id)})
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _level(finding.get("severity")),
            "message": {"text": str(finding.get("message") or finding.get("title") or rule_id)},
            "fingerprints": {"toolkit/v1": str(finding.get("fingerprint") or rule_id)},
            "properties": {
                "tool": finding.get("tool"),
                "category": finding.get("category"),
                "confidence": finding.get("confidence"),
                "fixedVersion": finding.get("fixed_version") or finding.get("fixedVersion"),
            },
        }
        path = finding.get("path")
        line = finding.get("line")
        if path:
            region = {"startLine": int(line)} if line else {}
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": str(path)}, "region": region}}]
        results.append(result)
    runs.append(
        {
            "tool": {
                "driver": {
                    "name": "devsecops-toolkit",
                    "version": str(report.get("toolkitVersion") or "unknown"),
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }
    )
    output.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": runs,
    }
    output.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return output


def _level(value: object) -> str:
    severity = str(value).lower()
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"
