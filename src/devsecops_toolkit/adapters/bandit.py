from __future__ import annotations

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


class BanditAdapter(ScannerAdapter):
    name = "bandit"
    category = Category.CODE
    executable = "bandit"

    def is_applicable(self, ctx: AdapterContext) -> bool:
        return any(c.technology == "python" and c.metadata.get("scope") != "auxiliary" for c in ctx.components)

    def run(self, ctx: AdapterContext) -> ScannerRun:
        if which(self.executable) is None:
            return missing_tool_run(self.name, self.category, self.executable)

        python_dirs = sorted(
            {
                str((ctx.root / c.path).resolve())
                for c in ctx.components
                if c.technology == "python" and c.metadata.get("scope") != "auxiliary"
            }
        )
        findings: list[Finding] = []
        messages: list[str] = []
        duration_total = 0
        raw_chunks: list[str] = []
        version = tool_version(self.executable)
        had_error = False

        for directory in python_dirs or [str(ctx.root)]:
            argv = [self.executable, "-r", "-f", "json", "-q", directory]
            result, duration = timed_run(argv, cwd=str(ctx.root), timeout=ctx.timeout_seconds)
            duration_total += duration
            raw_chunks.append(result.stdout or result.stderr)
            if result.timed_out:
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=version,
                    message=f"bandit timed out after {ctx.timeout_seconds}s",
                    duration_ms=duration_total,
                    findings=findings,
                )
            if result.returncode not in {0, 1}:
                had_error = True
                messages.append(f"bandit failed on {directory} (exit {result.returncode})")
                continue

            parsed = expect_json(result.stdout, expect_type=dict)
            if not parsed.ok:
                had_error = True
                messages.append(f"bandit unreadable JSON on {directory}: {parsed.error}")
                continue

            assert isinstance(parsed.data, dict)
            results, field_error = require_list_field(parsed.data, "results")
            if field_error:
                had_error = True
                messages.append(f"bandit JSON invalid on {directory}: {field_error}")
                continue

            assert results is not None
            for item in results:
                if not isinstance(item, dict):
                    had_error = True
                    messages.append(f"bandit results entry is not an object on {directory}")
                    break
                filename = item.get("filename")
                try:
                    rel = str(Path(filename).resolve().relative_to(ctx.root)).replace("\\", "/")
                except Exception:
                    rel = filename
                test_id = str(item.get("test_id") or "B000")
                findings.append(
                    Finding(
                        tool=self.name,
                        category=self.category.value,
                        severity=map_severity(str(item.get("issue_severity") or "medium")),
                        rule_id=test_id,
                        title=str(item.get("test_name") or test_id),
                        path=rel,
                        line=item.get("line_number"),
                        message=str(item.get("issue_text") or "")[:500],
                        fingerprint=fingerprint(
                            self.name, test_id, rel, str(item.get("line_number"))
                        ),
                    )
                )

        raw_path = write_raw(
            ctx.output_dir,
            self.name,
            "bandit.json",
            "\n".join(raw_chunks),
            enabled=keep_scanner_outputs(ctx.extra),
        )
        status = RunStatus.ERROR if had_error else status_from_findings(findings)
        return ScannerRun(
            scanner=self.name,
            category=self.category,
            status=status,
            version=version,
            findings=findings,
            duration_ms=duration_total,
            raw_report_path=str(raw_path) if raw_path else None,
            message="; ".join(messages) if messages else None,
            component_ids=[
                c.id for c in ctx.components
                if c.technology == "python" and c.metadata.get("scope") != "auxiliary"
            ],
        )
