from pathlib import Path
from unittest.mock import patch

from devsecops_toolkit.adapters.base import AdapterContext
from devsecops_toolkit.adapters.npm_audit import NpmAuditAdapter
from devsecops_toolkit.models import Component, Policy, RunStatus, Severity
from devsecops_toolkit.process import CommandResult


def test_npm_audit_parses_vulnerabilities_map(tmp_path: Path):
    component = Component(
        id="js:app",
        name="app",
        path=".",
        technology="node",
        ecosystem="javascript",
        evidence=[],
        metadata={
            "package_manager": "npm",
            "lockfile": "package-lock.json",
            "skip_duplicate_audit": False,
        },
    )
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    payload = {
        "vulnerabilities": {
            "left-pad": {
                "name": "left-pad",
                "severity": "high",
                "isDirect": True,
                "via": [{"source": 123, "title": "x"}],
                "range": "<=1.0.0",
            }
        }
    }
    result = CommandResult(
        argv=["npm", "audit"],
        returncode=1,
        stdout=__import__("json").dumps(payload),
        stderr="",
        timed_out=False,
        executable_found=True,
    )
    ctx = AdapterContext(
        root=tmp_path,
        output_dir=tmp_path / "out",
        components=[component],
        policy=Policy(
            version=1,
            mode="report",
            categories=["dependencies"],
            block_severity=Severity.HIGH,
            required_scanners=[],
        ),
        timeout_seconds=5,
        extra={},
    )
    with (
        patch("devsecops_toolkit.adapters.npm_audit.which", return_value="/usr/bin/npm"),
        patch("devsecops_toolkit.adapters.common.run_command", return_value=result),
        patch("devsecops_toolkit.adapters.common.tool_version", return_value="npm"),
    ):
        run = NpmAuditAdapter().run(ctx)
    assert run.status == RunStatus.COMPLETED_WITH_FINDINGS
    assert run.findings[0].package == "left-pad"


def test_npm_audit_clean_report_is_completed_clean(tmp_path: Path):
    component = Component(
        id="js:app",
        name="app",
        path=".",
        technology="angular",
        ecosystem="javascript",
        evidence=[],
        metadata={
            "package_manager": "npm",
            "lockfile": "package-lock.json",
            "skip_duplicate_audit": False,
        },
    )
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    result = CommandResult(
        argv=["npm", "audit"],
        returncode=0,
        stdout='{"vulnerabilities": {}}',
        stderr="",
        timed_out=False,
        executable_found=True,
    )
    ctx = AdapterContext(
        root=tmp_path,
        output_dir=tmp_path / "out",
        components=[component],
        policy=Policy(
            version=1,
            mode="report",
            categories=["dependencies"],
            block_severity=Severity.HIGH,
            required_scanners=[],
        ),
        timeout_seconds=5,
        extra={},
    )
    with (
        patch("devsecops_toolkit.adapters.npm_audit.which", return_value="/usr/bin/npm"),
        patch("devsecops_toolkit.adapters.common.run_command", return_value=result),
        patch("devsecops_toolkit.adapters.common.tool_version", return_value="npm"),
    ):
        run = NpmAuditAdapter().run(ctx)
    assert run.status == RunStatus.COMPLETED_CLEAN
