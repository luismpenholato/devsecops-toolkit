from pathlib import Path
from unittest.mock import patch

from devsecops_toolkit.adapters.base import AdapterContext
from devsecops_toolkit.adapters.npm_audit import NpmAuditAdapter
from devsecops_toolkit.adapters.semgrep import SemgrepAdapter
from devsecops_toolkit.models import Component, DetectionEvidence, Policy, RunStatus, Severity
from devsecops_toolkit.process import CommandResult


def _policy() -> Policy:
    return Policy(
        version=1,
        mode="report",
        categories=["code", "dependencies"],
        block_severity=Severity.HIGH,
        required_scanners=[],
        scanner_timeout_seconds=5,
    )


def test_missing_scanner_is_prerequisite_not_clean(tmp_path: Path):
    ctx = AdapterContext(
        root=tmp_path,
        output_dir=tmp_path / "out",
        components=[
            Component(
                id="py:app",
                name="app",
                path=".",
                technology="python",
                ecosystem="pypi",
                evidence=[DetectionEvidence(kind="file", path="pyproject.toml")],
            )
        ],
        policy=_policy(),
        timeout_seconds=5,
    )
    with patch("devsecops_toolkit.adapters.semgrep.which", return_value=None):
        run = SemgrepAdapter().run(ctx)
    assert run.status == RunStatus.PREREQUISITE_MISSING
    assert run.findings == []


def test_timeout_is_error_not_clean(tmp_path: Path):
    ctx = AdapterContext(
        root=tmp_path,
        output_dir=tmp_path / "out",
        components=[
            Component(
                id="py:app",
                name="app",
                path=".",
                technology="python",
                ecosystem="pypi",
                evidence=[],
            )
        ],
        policy=_policy(),
        timeout_seconds=1,
    )
    timed_out = CommandResult(
        argv=["semgrep"],
        returncode=124,
        stdout="",
        stderr="timed out",
        timed_out=True,
        executable_found=True,
    )
    with (
        patch("devsecops_toolkit.adapters.semgrep.which", return_value="/usr/bin/semgrep"),
        patch("devsecops_toolkit.adapters.common.run_command", return_value=timed_out),
        patch("devsecops_toolkit.adapters.common.tool_version", return_value="semgrep 1.0"),
    ):
        run = SemgrepAdapter().run(ctx)
    assert run.status == RunStatus.ERROR


def test_yarn_lockfile_not_audited_with_npm(tmp_path: Path):
    component = Component(
        id="js:pkg",
        name="pkg",
        path=".",
        technology="react",
        ecosystem="javascript",
        evidence=[],
        metadata={
            "package_manager": "yarn",
            "lockfile": "yarn.lock",
            "skip_duplicate_audit": False,
        },
    )
    ctx = AdapterContext(
        root=tmp_path,
        output_dir=tmp_path / "out",
        components=[component],
        policy=_policy(),
        timeout_seconds=5,
    )
    assert NpmAuditAdapter().is_applicable(ctx) is False
