from __future__ import annotations

from devsecops_toolkit.adapters.base import AdapterContext, ScannerAdapter
from devsecops_toolkit.adapters.common import (
    fingerprint,
    keep_scanner_outputs,
    map_severity,
    missing_tool_run,
    parse_json_safe,
    status_from_findings,
    timed_run,
    tool_version,
    write_raw,
)
from devsecops_toolkit.models import Category, Finding, RunStatus, ScannerRun
from devsecops_toolkit.process import which


class TrivyImageAdapter(ScannerAdapter):
    name = "trivy-image"
    category = Category.IMAGE
    executable = "trivy"

    def is_applicable(self, ctx: AdapterContext) -> bool:
        return bool(ctx.image)

    def run(self, ctx: AdapterContext) -> ScannerRun:
        if which(self.executable) is None:
            return missing_tool_run(self.name, self.category, self.executable)
        if not ctx.image:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.NOT_APPLICABLE,
                message="no image reference provided",
            )

        argv = [
            self.executable,
            "image",
            "--format",
            "json",
            "--quiet",
            ctx.image,
        ]
        result, duration = timed_run(argv, cwd=str(ctx.root), timeout=ctx.timeout_seconds)
        raw_path = write_raw(
            ctx.output_dir, self.name, "trivy-image.json", result.stdout or result.stderr,
            enabled=keep_scanner_outputs(ctx.extra),
        )
        version = tool_version(self.executable, ["version"])

        if result.timed_out:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.ERROR,
                version=version,
                message=f"trivy image timed out after {ctx.timeout_seconds}s",
                duration_ms=duration,
                raw_report_path=str(raw_path),
            )

        data = parse_json_safe(result.stdout)
        if data is None:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.ERROR,
                version=version,
                message=f"trivy image returned invalid JSON (exit {result.returncode})",
                duration_ms=duration,
                raw_report_path=str(raw_path),
            )

        findings: list[Finding] = []
        for res in data.get("Results") or []:
            for vuln in res.get("Vulnerabilities") or []:
                findings.append(
                    Finding(
                        tool=self.name,
                        category=self.category.value,
                        severity=map_severity(str(vuln.get("Severity"))),
                        rule_id=str(vuln.get("VulnerabilityID") or "CVE"),
                        title=str(vuln.get("Title") or vuln.get("VulnerabilityID")),
                        package=vuln.get("PkgName"),
                        installed_version=str(vuln.get("InstalledVersion") or "") or None,
                        fixed_version=str(vuln.get("FixedVersion") or "") or None,
                        fingerprint=fingerprint(
                            self.name,
                            str(vuln.get("VulnerabilityID")),
                            str(vuln.get("PkgName")),
                            str(vuln.get("InstalledVersion")),
                            ctx.image,
                        ),
                        extra={"image": ctx.image},
                    )
                )

        return ScannerRun(
            scanner=self.name,
            category=self.category,
            status=status_from_findings(findings),
            version=version,
            findings=findings,
            duration_ms=duration,
            raw_report_path=str(raw_path),
            message=f"scanned image identity: {ctx.image}",
        )
