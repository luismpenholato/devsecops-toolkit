from __future__ import annotations

import json
import re
from pathlib import Path

from devsecops_toolkit.adapters.base import AdapterContext, ScannerAdapter
from devsecops_toolkit.adapters.common import (
    fingerprint,
    keep_scanner_outputs,
    map_severity,
    write_raw,
)
from devsecops_toolkit.models import Category, Finding, RunStatus, ScannerRun, Severity
from devsecops_toolkit.reports.redaction import redact_text

_CONFIDENCE_RE = re.compile(r"\(([^)]+)\)\s*$")


def zap_severity(alert: dict) -> Severity:
    """Prefer numeric riskcode; fall back to leading token of riskdesc."""
    riskcode = alert.get("riskcode")
    if riskcode is not None and str(riskcode).strip() != "":
        return map_severity(str(riskcode).strip())
    riskdesc = alert.get("riskdesc")
    if riskdesc:
        return map_severity(str(riskdesc))
    return map_severity(str(alert.get("risk") or "medium"))


def zap_confidence(alert: dict) -> str | None:
    riskdesc = str(alert.get("riskdesc") or "")
    match = _CONFIDENCE_RE.search(riskdesc)
    if match:
        return match.group(1).strip()
    confidence = alert.get("confidence")
    return str(confidence) if confidence is not None else None


class ZapImportAdapter(ScannerAdapter):
    """Import an OWASP ZAP JSON report produced separately.

    Repository scan never crawls or probes URLs found in source.
    """

    name = "zap-import"
    category = Category.RUNTIME
    executable = "zap-import"

    def is_applicable(self, ctx: AdapterContext) -> bool:
        return bool(ctx.extra.get("zap_report"))

    def run(self, ctx: AdapterContext) -> ScannerRun:
        zap_path = Path(str(ctx.extra.get("zap_report"))).resolve()
        if not zap_path.is_file():
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.PREREQUISITE_MISSING,
                message=f"ZAP report not found: {zap_path}",
            )

        try:
            data = json.loads(zap_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.ERROR,
                message="ZAP report is not valid JSON",
            )

        findings: list[Finding] = []
        sites = data.get("site") or []
        if isinstance(sites, dict):
            sites = [sites]
        for site in sites:
            alerts = site.get("alerts") or []
            for alert in alerts:
                if not isinstance(alert, dict):
                    continue
                plugin = str(alert.get("pluginid") or alert.get("alertRef") or "zap")
                title = str(alert.get("alert") or alert.get("name") or plugin)
                severity = zap_severity(alert)
                confidence = zap_confidence(alert)
                solution = redact_text(str(alert.get("solution") or "")).strip()
                description = redact_text(str(alert.get("desc") or ""))[:500]
                instances = alert.get("instances")
                if not isinstance(instances, list) or not instances:
                    instances = [{}]
                for index, instance in enumerate(instances):
                    inst = instance if isinstance(instance, dict) else {}
                    uri = inst.get("uri") or inst.get("url")
                    path = str(uri) if uri else None
                    evidence = redact_text(str(inst.get("evidence") or ""))[:200] or None
                    findings.append(
                        Finding(
                            tool=self.name,
                            category=self.category.value,
                            severity=severity,
                            rule_id=plugin,
                            title=title,
                            path=path,
                            message=description,
                            remediation=solution or None,
                            fingerprint=fingerprint(
                                self.name, plugin, path, str(index), title
                            ),
                            extra={
                                "source_report": str(zap_path.name),
                                "confidence": confidence,
                                "evidence": evidence,
                                "instance_index": index,
                            },
                        )
                    )

        raw_path = write_raw(
            ctx.output_dir,
            self.name,
            "zap-import.json",
            redact_text(zap_path.read_text(encoding="utf-8", errors="replace")),
            enabled=keep_scanner_outputs(ctx.extra),
        )
        status = RunStatus.COMPLETED_WITH_FINDINGS if findings else RunStatus.COMPLETED_CLEAN
        return ScannerRun(
            scanner=self.name,
            category=self.category,
            status=status,
            findings=findings,
            raw_report_path=str(raw_path) if raw_path else None,
            message="imported external ZAP JSON; no live URL probing performed",
        )

    def doctor(self) -> dict:
        return {
            "scanner": self.name,
            "executable": "(import only)",
            "available": True,
            "path": None,
            "version": "import",
            "category": self.category.value,
        }
