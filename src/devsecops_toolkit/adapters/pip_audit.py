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


class PipAuditAdapter(ScannerAdapter):
    name = "pip-audit"
    category = Category.DEPENDENCIES
    executable = "pip-audit"

    def is_applicable(self, ctx: AdapterContext) -> bool:
        return any(
            c.technology == "python"
            and c.metadata.get("scope") != "auxiliary"
            and c.metadata.get("requirements_files")
            for c in ctx.components
        )

    def run(self, ctx: AdapterContext) -> ScannerRun:
        if which(self.executable) is None:
            return missing_tool_run(self.name, self.category, self.executable)

        targets = [
            c for c in ctx.components
            if c.technology == "python" and c.metadata.get("scope") != "auxiliary"
            and c.metadata.get("requirements_files")
        ]
        findings: list[Finding] = []
        messages: list[str] = []
        duration_total = 0
        raw_parts: list[str] = []
        version = tool_version(self.executable)

        for component in targets:
            req_files = component.metadata.get("requirements_files") or []
            if not req_files:
                messages.append(
                    f"pip-audit skipped for {component.path}: no requirements*.txt "
                    "(will not install project dependencies or invent a freeze)"
                )
                continue

            for req in req_files:
                req_path = (ctx.root / req).resolve()
                argv = [
                    self.executable,
                    "-r",
                    str(req_path),
                    "--format",
                    "json",
                    "--progress-spinner",
                    "off",
                ]
                result, duration = timed_run(argv, cwd=str(ctx.root), timeout=ctx.timeout_seconds)
                duration_total += duration
                raw_parts.append(result.stdout or result.stderr)
                if result.timed_out:
                    return ScannerRun(
                        scanner=self.name,
                        category=self.category,
                        status=RunStatus.ERROR,
                        version=version,
                        message=f"pip-audit timed out after {ctx.timeout_seconds}s",
                        duration_ms=duration_total,
                    )
                data = parse_json_safe(result.stdout)
                if data is None:
                    if result.returncode not in {0, 1}:
                        messages.append(f"pip-audit failed for {req} (exit {result.returncode})")
                    continue
                deps = data if isinstance(data, list) else data.get("dependencies") or data.get("vulns") or []
                if isinstance(data, dict) and "dependencies" in data:
                    deps = data["dependencies"]
                for dep in deps:
                    name = dep.get("name") or dep.get("package")
                    installed = str(dep.get("version") or dep.get("installed_version") or "")
                    for vuln in dep.get("vulns") or dep.get("vulnerabilities") or []:
                        fixes = vuln.get("fix_versions") or vuln.get("fixed_versions") or []
                        fixed = fixes[0] if fixes else None
                        findings.append(
                            Finding(
                                tool=self.name,
                                category=self.category.value,
                                severity=map_severity(str(vuln.get("severity") or "high")),
                                rule_id=str(vuln.get("id") or vuln.get("aliases") or "vuln"),
                                title=f"{name}@{installed}",
                                component=component.id,
                                path=component.path,
                                package=name,
                                installed_version=installed,
                                fixed_version=str(fixed) if fixed else None,
                                fingerprint=fingerprint(self.name, str(vuln.get("id")), name, installed),
                            )
                        )

        raw_path = write_raw(
            ctx.output_dir, self.name, "pip-audit.json", "\n".join(raw_parts) or "[]",
            enabled=keep_scanner_outputs(ctx.extra),
        )
        if messages and not findings and all("skipped" in m for m in messages):
            status = RunStatus.PREREQUISITE_MISSING
        else:
            status = status_from_findings(findings)

        return ScannerRun(
            scanner=self.name,
            category=self.category,
            status=status,
            version=version,
            findings=findings,
            duration_ms=duration_total,
            raw_report_path=str(raw_path),
            message="; ".join(messages) if messages else None,
            component_ids=[c.id for c in targets],
        )
