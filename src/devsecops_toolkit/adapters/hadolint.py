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


class HadolintAdapter(ScannerAdapter):
    name = "hadolint"
    category = Category.DOCKERFILE
    executable = "hadolint"

    def is_applicable(self, ctx: AdapterContext) -> bool:
        return any(c.technology == "dockerfile" for c in ctx.components)

    def run(self, ctx: AdapterContext) -> ScannerRun:
        if which(self.executable) is None:
            return missing_tool_run(self.name, self.category, self.executable)

        dockerfiles = [
            (ctx.root / c.metadata["dockerfile"]).resolve()
            for c in ctx.components
            if c.technology == "dockerfile" and c.metadata.get("dockerfile")
        ]
        findings: list[Finding] = []
        duration_total = 0
        raw_parts: list[str] = []
        version = tool_version(self.executable)

        for dockerfile in dockerfiles:
            argv = [self.executable, "-f", "json", str(dockerfile)]
            result, duration = timed_run(argv, cwd=str(ctx.root), timeout=ctx.timeout_seconds)
            duration_total += duration
            raw_parts.append(result.stdout or result.stderr)
            if result.timed_out:
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=version,
                    message=f"hadolint timed out after {ctx.timeout_seconds}s",
                    duration_ms=duration_total,
                )
            data = parse_json_safe(result.stdout)
            if data is None:
                if result.returncode not in {0, 1}:
                    return ScannerRun(
                        scanner=self.name,
                        category=self.category,
                        status=RunStatus.ERROR,
                        version=version,
                        message=f"hadolint invalid JSON (exit {result.returncode})",
                        duration_ms=duration_total,
                    )
                continue
            for item in data:
                try:
                    rel = str(dockerfile.relative_to(ctx.root)).replace("\\", "/")
                except Exception:
                    rel = str(dockerfile)
                code = str(item.get("code") or "DL0000")
                findings.append(
                    Finding(
                        tool=self.name,
                        category=self.category.value,
                        severity=map_severity(str(item.get("level") or "warning")),
                        rule_id=code,
                        title=code,
                        path=rel,
                        line=item.get("line"),
                        message=str(item.get("message") or "")[:500],
                        fingerprint=fingerprint(self.name, code, rel, str(item.get("line"))),
                    )
                )

        raw_path = write_raw(
            ctx.output_dir, self.name, "hadolint.json", "\n".join(raw_parts) or "[]",
            enabled=keep_scanner_outputs(ctx.extra),
        )
        return ScannerRun(
            scanner=self.name,
            category=self.category,
            status=status_from_findings(findings),
            version=version,
            findings=findings,
            duration_ms=duration_total,
            raw_report_path=str(raw_path),
            component_ids=[c.id for c in ctx.components if c.technology == "dockerfile"],
        )
