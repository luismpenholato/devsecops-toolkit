from __future__ import annotations

import tempfile
from pathlib import Path

from devsecops_toolkit.adapters.base import AdapterContext, ScannerAdapter
from devsecops_toolkit.adapters.common import (
    expect_json,
    fingerprint,
    keep_scanner_outputs,
    missing_tool_run,
    status_from_findings,
    timed_run,
    tool_version,
    write_raw,
)
from devsecops_toolkit.gitinfo import is_shallow_clone
from devsecops_toolkit.models import Category, Finding, RunStatus, ScannerRun, Severity
from devsecops_toolkit.process import which
from devsecops_toolkit.reports.redaction import REDACTED


class GitleaksAdapter(ScannerAdapter):
    name = "gitleaks"
    category = Category.SECRETS
    executable = "gitleaks"

    def is_applicable(self, ctx: AdapterContext) -> bool:
        return True

    def run(self, ctx: AdapterContext) -> ScannerRun:
        if which(self.executable) is None:
            return missing_tool_run(self.name, self.category, self.executable)

        scan_history = bool(ctx.extra.get("scan_git_history", False))
        shallow = is_shallow_clone(ctx.root)
        keep = keep_scanner_outputs(ctx.extra)

        with tempfile.TemporaryDirectory(prefix="dst-gitleaks-") as tmp:
            report_file = Path(tmp) / "gitleaks.json"
            argv = [
                self.executable,
                "detect",
                "--source",
                str(ctx.root),
                "--report-format",
                "json",
                "--report-path",
                str(report_file),
                "--no-banner",
                "--redact",
            ]
            if not scan_history:
                argv.insert(2, "--no-git")
                mode_note = "working tree scan (no git history)"
            else:
                mode_note = "git history scan"

            result, duration = timed_run(argv, cwd=str(ctx.root), timeout=ctx.timeout_seconds)
            version = tool_version(self.executable, ["version"])

            if result.timed_out:
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=version,
                    message=f"gitleaks timed out after {ctx.timeout_seconds}s",
                    duration_ms=duration,
                )

            content = ""
            if report_file.is_file():
                content = report_file.read_text(encoding="utf-8", errors="replace")

            raw_path = write_raw(
                ctx.output_dir,
                self.name,
                "gitleaks.json",
                content,
                enabled=keep,
            )

            if result.returncode not in {0, 1}:
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=version,
                    duration_ms=duration,
                    raw_report_path=str(raw_path) if raw_path else None,
                    message=f"gitleaks exit {result.returncode}; {mode_note}",
                )

            if result.returncode == 1 and not content.strip():
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=version,
                    duration_ms=duration,
                    raw_report_path=str(raw_path) if raw_path else None,
                    message="gitleaks reported findings but report file is missing or empty",
                )

            if result.returncode == 0 and not content.strip():
                content = "[]"

            parsed = expect_json(content, expect_type=list)
            if not parsed.ok:
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=version,
                    duration_ms=duration,
                    raw_report_path=str(raw_path) if raw_path else None,
                    message=f"gitleaks report unreadable: {parsed.error}",
                )

            assert isinstance(parsed.data, list)
            findings: list[Finding] = []
            unusable = 0
            for item in parsed.data:
                if not isinstance(item, dict):
                    unusable += 1
                    continue
                file_path = item.get("File") or item.get("file")
                try:
                    rel = (
                        str(Path(file_path).resolve().relative_to(ctx.root)).replace("\\", "/")
                        if file_path
                        else None
                    )
                except Exception:
                    rel = file_path
                rule_id = str(item.get("RuleID") or item.get("rule") or "secret")
                line = item.get("StartLine") or item.get("startLine")
                findings.append(
                    Finding(
                        tool=self.name,
                        category=self.category.value,
                        severity=Severity.HIGH,
                        rule_id=rule_id,
                        title=str(item.get("Description") or rule_id),
                        path=rel,
                        line=line,
                        message=f"Potential secret detected ({REDACTED})",
                        remediation="Rotate the credential and remove it from the working tree/history.",
                        fingerprint=fingerprint(self.name, rule_id, rel, str(line)),
                        extra={"redacted": True},
                    )
                )

            # Exit 1 means leaks found — empty or unusable report is an error, not clean.
            if result.returncode == 1 and not findings:
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=version,
                    duration_ms=duration,
                    raw_report_path=str(raw_path) if raw_path else None,
                    message=(
                        "gitleaks exit 1 indicated findings but report had no usable records"
                        + (f" ({unusable} unusable entries)" if unusable else "")
                    ),
                )

            notes = [mode_note]
            if shallow is True and scan_history:
                notes.append("shallow clone detected — history coverage may be incomplete")

            return ScannerRun(
                scanner=self.name,
                category=self.category,
                status=status_from_findings(findings),
                version=version,
                findings=findings,
                duration_ms=duration,
                raw_report_path=str(raw_path) if raw_path else None,
                message="; ".join(notes),
            )
