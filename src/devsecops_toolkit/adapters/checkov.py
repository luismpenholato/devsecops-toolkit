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


class CheckovAdapter(ScannerAdapter):
    name = "checkov"
    category = Category.INFRASTRUCTURE
    executable = "checkov"

    def is_applicable(self, ctx: AdapterContext) -> bool:
        return any(c.technology in {"iac", "dockerfile", "docker-compose"} for c in ctx.components)

    def run(self, ctx: AdapterContext) -> ScannerRun:
        if which(self.executable) is None:
            return missing_tool_run(self.name, self.category, self.executable)

        argv = [
            self.executable,
            "--directory",
            str(ctx.root),
            "--output",
            "json",
            "--quiet",
            "--compact",
        ]
        result, duration = timed_run(argv, cwd=str(ctx.root), timeout=ctx.timeout_seconds)
        raw_path = write_raw(
            ctx.output_dir, self.name, "checkov.json", result.stdout or result.stderr,
            enabled=keep_scanner_outputs(ctx.extra),
        )
        version = tool_version(self.executable)

        if result.timed_out:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.ERROR,
                version=version,
                message=f"checkov timed out after {ctx.timeout_seconds}s",
                duration_ms=duration,
                raw_report_path=str(raw_path),
            )

        data = parse_json_safe(result.stdout)
        if data is None:
            # checkov may return a list of framework reports
            if result.returncode not in {0, 1}:
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=version,
                    message=f"checkov invalid JSON (exit {result.returncode})",
                    duration_ms=duration,
                    raw_report_path=str(raw_path),
                )
            data = {}

        findings: list[Finding] = []
        reports = data if isinstance(data, list) else [data]
        for report in reports:
            failed = (report.get("results") or {}).get("failed_checks") or []
            for item in failed:
                file_path = item.get("file_path") or item.get("repo_file_path")
                if file_path:
                    file_path = str(file_path).lstrip("/")
                check_id = str(item.get("check_id") or "CKV")
                findings.append(
                    Finding(
                        tool=self.name,
                        category=self.category.value,
                        severity=map_severity(str(item.get("severity") or "medium")),
                        rule_id=check_id,
                        title=str(item.get("check_name") or check_id),
                        path=file_path,
                        line=(item.get("file_line_range") or [None])[0],
                        message=str(item.get("description") or item.get("guideline") or "")[:500],
                        fingerprint=fingerprint(self.name, check_id, file_path, str(item.get("resource"))),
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
            message="checkov supports terraform/cloudformation/kubernetes/dockerfile/helm among others",
        )
