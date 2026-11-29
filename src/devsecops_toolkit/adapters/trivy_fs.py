from __future__ import annotations

from devsecops_toolkit.adapters.base import AdapterContext, ScannerAdapter
from devsecops_toolkit.adapters.common import (
    expect_json,
    fingerprint,
    keep_scanner_outputs,
    map_severity,
    missing_tool_run,
    require_list_field,
    status_from_findings,
    timed_run,
    tool_version,
    write_raw,
)
from devsecops_toolkit.models import Category, Finding, RunStatus, ScannerRun
from devsecops_toolkit.process import which


class TrivyFsAdapter(ScannerAdapter):
    name = "trivy-fs"
    category = Category.DEPENDENCIES
    executable = "trivy"

    def is_applicable(self, ctx: AdapterContext) -> bool:
        return any(
            c.ecosystem in {"javascript", "pypi", "nuget", "container"}
            or c.technology in {"python", "node", "react", "angular", "dotnet", "dockerfile"}
            for c in ctx.components
        )

    def run(self, ctx: AdapterContext) -> ScannerRun:
        if which(self.executable) is None:
            return missing_tool_run(self.name, self.category, self.executable)

        argv = [
            self.executable,
            "fs",
            "--format",
            "json",
            "--quiet",
            "--scanners",
            "vuln",
            str(ctx.root),
        ]
        result, duration = timed_run(argv, cwd=str(ctx.root), timeout=ctx.timeout_seconds)
        raw_path = write_raw(
            ctx.output_dir, self.name, "trivy-fs.json", result.stdout or result.stderr,
            enabled=keep_scanner_outputs(ctx.extra),
        )
        version = tool_version(self.executable, ["version"])

        if result.timed_out:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.ERROR,
                version=version,
                message=f"trivy fs timed out after {ctx.timeout_seconds}s",
                duration_ms=duration,
                raw_report_path=str(raw_path),
            )

        parsed = expect_json(result.stdout, expect_type=dict)
        if not parsed.ok:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.ERROR,
                version=version,
                message=f"trivy fs returned invalid JSON (exit {result.returncode}): {parsed.error}",
                duration_ms=duration,
                raw_report_path=str(raw_path) if raw_path else None,
            )

        assert isinstance(parsed.data, dict)
        # Trivy may omit Results when empty; null is invalid.
        if "Results" in parsed.data and parsed.data["Results"] is None:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.ERROR,
                version=version,
                message="trivy fs JSON field 'Results' is null",
                duration_ms=duration,
                raw_report_path=str(raw_path) if raw_path else None,
            )
        if "Results" in parsed.data:
            results, field_error = require_list_field(parsed.data, "Results")
            if field_error:
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=version,
                    message=f"trivy fs JSON invalid: {field_error}",
                    duration_ms=duration,
                    raw_report_path=str(raw_path) if raw_path else None,
                )
        else:
            results = []

        findings: list[Finding] = []
        assert results is not None
        for res in results:
            if not isinstance(res, dict):
                continue
            target = res.get("Target")
            for vuln in res.get("Vulnerabilities") or []:
                pkg = vuln.get("PkgName")
                installed = vuln.get("InstalledVersion")
                fixed = vuln.get("FixedVersion") or None
                findings.append(
                    Finding(
                        tool=self.name,
                        category=self.category.value,
                        severity=map_severity(str(vuln.get("Severity"))),
                        rule_id=str(vuln.get("VulnerabilityID") or "CVE"),
                        title=str(vuln.get("Title") or vuln.get("VulnerabilityID")),
                        path=str(target) if target else None,
                        package=pkg,
                        installed_version=str(installed) if installed else None,
                        fixed_version=str(fixed) if fixed else None,
                        message=str(vuln.get("Description") or "")[:300],
                        fingerprint=fingerprint(
                            self.name, str(vuln.get("VulnerabilityID")), pkg, str(installed), str(target)
                        ),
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
            message="trivy fs may query vulnerability databases (external network)",
        )
