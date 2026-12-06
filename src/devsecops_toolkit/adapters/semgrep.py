from __future__ import annotations

import os
from pathlib import Path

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


class SemgrepAdapter(ScannerAdapter):
    name = "semgrep"
    category = Category.CODE
    executable = "semgrep"

    def is_applicable(self, ctx: AdapterContext) -> bool:
        techs = {c.technology for c in ctx.components}
        return bool(
            techs
            & {
                "python",
                "node",
                "react",
                "angular",
                "vue",
                "dotnet",
                "javascript",
            }
            or any(c.ecosystem in {"javascript", "pypi", "nuget"} for c in ctx.components)
        )

    def run(self, ctx: AdapterContext) -> ScannerRun:
        if which(self.executable) is None:
            return missing_tool_run(self.name, self.category, self.executable)

        argv = [
            self.executable,
            "scan",
            "--config",
            os.environ.get("SEMGREP_CI_CONFIG", "auto"),
            "--json",
            "--quiet",
            "--metrics=off",
            "--disable-version-check",
            str(ctx.root),
        ]
        for pattern in ("*.dax", "*.daxquery", "*.pbix", "*.pbit"):
            argv[2:2] = ["--exclude", pattern]
        for directory in (
            "node_modules",
            "obj",
            "bin",
            "dist",
            "coverage",
            ".angular",
            ".git",
        ):
            argv[2:2] = ["--exclude", f"{directory}/**"]
        for extension in (
            "*.cs",
            "*.cshtml",
            "*.js",
            "*.jsx",
            "*.ts",
            "*.tsx",
            "*.py",
            "*.java",
            "*.go",
            "*.php",
            "*.rb",
            "*.kt",
            "*.swift",
        ):
            argv[2:2] = ["--include", extension]
        result, duration = timed_run(argv, cwd=str(ctx.root), timeout=ctx.timeout_seconds)
        raw_path = write_raw(
            ctx.output_dir,
            self.name,
            "semgrep.json",
            result.stdout or "",
            enabled=keep_scanner_outputs(ctx.extra),
        )
        version = tool_version(self.executable)

        if result.timed_out:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.ERROR,
                version=version,
                message=f"semgrep timed out after {ctx.timeout_seconds}s",
                duration_ms=duration,
                raw_report_path=str(raw_path) if raw_path else None,
            )

        if result.returncode not in {0, 1}:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.ERROR,
                version=version,
                message=f"semgrep failed with unexpected exit {result.returncode}",
                duration_ms=duration,
                raw_report_path=str(raw_path) if raw_path else None,
            )

        parsed = expect_json(result.stdout, expect_type=dict)
        if not parsed.ok:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.ERROR,
                version=version,
                message=f"semgrep produced unreadable output (exit {result.returncode}): {parsed.error}",
                duration_ms=duration,
                raw_report_path=str(raw_path) if raw_path else None,
            )

        assert isinstance(parsed.data, dict)
        results, field_error = require_list_field(parsed.data, "results")
        if field_error:
            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=RunStatus.ERROR,
                version=version,
                message=f"semgrep JSON invalid: {field_error}",
                duration_ms=duration,
                raw_report_path=str(raw_path) if raw_path else None,
            )

        findings: list[Finding] = []
        assert results is not None
        for item in results:
            if not isinstance(item, dict):
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=version,
                    message="semgrep results contain a non-object entry",
                    duration_ms=duration,
                    raw_report_path=str(raw_path) if raw_path else None,
                    findings=findings,
                )
            path = item.get("path")
            try:
                rel = (
                    str(Path(path).resolve().relative_to(ctx.root)).replace("\\", "/")
                    if path
                    else None
                )
            except Exception:
                rel = path
            check_id = str(item.get("check_id") or "unknown")
            extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
            line = (
                (item.get("start") or {}).get("line")
                if isinstance(item.get("start"), dict)
                else None
            )
            message = str(extra.get("message") or "")[:500]
            fix = extra.get("fix") if isinstance(extra.get("fix"), str) else None
            findings.append(
                Finding(
                    tool=self.name,
                    category=self.category.value,
                    severity=map_severity(str(extra.get("severity") or "medium")),
                    rule_id=check_id,
                    title=message.splitlines()[0][:200] if message else check_id,
                    path=rel,
                    line=line,
                    message=message or None,
                    remediation=fix[:500] if fix else None,
                    fingerprint=fingerprint(self.name, check_id, rel, str(line)),
                    confidence="medium" if "sql-injection" in check_id.lower() else "high",
                )
            )

        return ScannerRun(
            scanner=self.name,
            category=self.category,
            status=status_from_findings(findings),
            version=version,
            findings=findings,
            duration_ms=duration,
            raw_report_path=str(raw_path) if raw_path else None,
            message=f"rules: semgrep --config {os.environ.get('SEMGREP_CI_CONFIG', 'auto')}",
        )
