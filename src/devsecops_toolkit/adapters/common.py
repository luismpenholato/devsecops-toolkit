from __future__ import annotations

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from devsecops_toolkit.models import Category, Finding, RunStatus, ScannerRun, Severity
from devsecops_toolkit.process import CommandResult, run_command, which
from devsecops_toolkit.reports.redaction import sanitize_json_text


@dataclass
class ParsedJson:
    data: dict | list | None
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.data is not None


def missing_tool_run(scanner: str, category: Category, executable: str) -> ScannerRun:
    return ScannerRun(
        scanner=scanner,
        category=category,
        status=RunStatus.PREREQUISITE_MISSING,
        message=f"{executable} is not installed or not on PATH",
    )


def timed_run(argv: list[str], *, cwd: str | None, timeout: int) -> tuple[CommandResult, int]:
    started = time.perf_counter()
    result = run_command(argv, cwd=cwd, timeout=timeout)
    elapsed = int((time.perf_counter() - started) * 1000)
    return result, elapsed


def keep_scanner_outputs(ctx_extra: dict) -> bool:
    return bool(ctx_extra.get("keep_scanner_outputs", False))


def write_raw(
    output_dir: Path,
    scanner: str,
    filename: str,
    content: str,
    *,
    enabled: bool,
) -> Path | None:
    """Write sanitized scanner diagnostics only when explicitly enabled."""
    if not enabled:
        return None
    target_dir = output_dir / "diagnostics" / scanner
    target_dir.mkdir(parents=True, exist_ok=True)
    path = target_dir / filename
    path.write_text(sanitize_json_text(content), encoding="utf-8")
    return path


def parse_json_safe(text: str) -> dict | list | None:
    return expect_json(text).data


def expect_json(text: str | None, *, expect_type: type | tuple[type, ...] | None = None) -> ParsedJson:
    """Parse scanner JSON. Empty or invalid input is an error — never invent an empty findings list."""
    if text is None or not str(text).strip():
        return ParsedJson(data=None, error="empty output when JSON report was expected")
    try:
        data = json.loads(str(text))
    except json.JSONDecodeError as exc:
        return ParsedJson(data=None, error=f"invalid JSON: {exc.msg}")
    if expect_type is not None and not isinstance(data, expect_type):
        return ParsedJson(
            data=None,
            error=f"JSON type {type(data).__name__} incompatible with expected format",
        )
    return ParsedJson(data=data, error=None)


def require_list_field(data: dict[str, Any], field: str) -> tuple[list[Any] | None, str | None]:
    """Require a JSON object field to be a real list (not missing, null, or wrong type)."""
    if field not in data:
        return None, f"missing required field '{field}'"
    value = data[field]
    if value is None:
        return None, f"field '{field}' is null"
    if not isinstance(value, list):
        return None, f"field '{field}' must be a list, got {type(value).__name__}"
    return value, None


def status_from_findings(findings: list[Finding]) -> RunStatus:
    return RunStatus.COMPLETED_WITH_FINDINGS if findings else RunStatus.COMPLETED_CLEAN


def tool_version(executable: str, args: list[str] | None = None) -> str | None:
    if which(executable) is None:
        return None
    argv = [executable, *(args or ["--version"])]
    result = run_command(argv, timeout=20)
    blob = (result.stdout or result.stderr or "").strip()
    return blob.splitlines()[0] if blob else None


def map_severity(value: str | None) -> Severity:
    return Severity.from_str(value)


def fingerprint(*parts: str | None) -> str:
    return "|".join(p or "" for p in parts)
