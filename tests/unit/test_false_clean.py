from pathlib import Path
from unittest.mock import patch

import pytest

from devsecops_toolkit.adapters.base import AdapterContext
from devsecops_toolkit.adapters.gitleaks import GitleaksAdapter
from devsecops_toolkit.adapters.nuget_audit import NugetAuditAdapter
from devsecops_toolkit.adapters.semgrep import SemgrepAdapter
from devsecops_toolkit.models import Component, Policy, RunStatus, Severity
from devsecops_toolkit.process import CommandResult


def _ctx(tmp_path: Path, components: list[Component]) -> AdapterContext:
    return AdapterContext(
        root=tmp_path,
        output_dir=tmp_path / "out",
        components=components,
        policy=Policy(
            version=1,
            mode="report",
            categories=["code", "dependencies", "secrets"],
            block_severity=Severity.HIGH,
            required_scanners=[],
            scanner_timeout_seconds=5,
        ),
        timeout_seconds=5,
        extra={},
    )


@pytest.mark.parametrize(
    ("stdout", "expect_findings_empty"),
    [
        ("not-json", True),
        ("", True),
    ],
    ids=["invalid-json", "empty-stdout"],
)
def test_semgrep_unusable_stdout_is_error_not_clean(
    tmp_path: Path, stdout: str, expect_findings_empty: bool
):
    py = Component(
        id="py:a",
        name="a",
        path=".",
        technology="python",
        ecosystem="pypi",
        evidence=[],
    )
    payload = CommandResult(
        argv=["semgrep"],
        returncode=0,
        stdout=stdout,
        stderr="",
        timed_out=False,
        executable_found=True,
    )
    with (
        patch("devsecops_toolkit.adapters.semgrep.which", return_value="/usr/bin/semgrep"),
        patch("devsecops_toolkit.adapters.common.run_command", return_value=payload),
        patch("devsecops_toolkit.adapters.common.tool_version", return_value="semgrep"),
    ):
        run = SemgrepAdapter().run(_ctx(tmp_path, [py]))
    assert run.status == RunStatus.ERROR
    if expect_findings_empty:
        assert run.findings == []


def test_nuget_skips_call_without_restore_data(tmp_path: Path):
    project = tmp_path / "Api.csproj"
    project.write_text("<Project />", encoding="utf-8")
    component = Component(
        id="dotnet:Api.csproj",
        name="Api",
        path=".",
        technology="dotnet",
        ecosystem="nuget",
        evidence=[],
        metadata={
            "project_file": "Api.csproj",
            "resolved_versions_available": False,
            "audit_limitation": "no assets",
        },
    )
    with (
        patch("devsecops_toolkit.adapters.nuget_audit.which", return_value="/usr/bin/dotnet"),
        patch("devsecops_toolkit.adapters.nuget_audit.tool_version", return_value="dotnet"),
        patch("devsecops_toolkit.adapters.nuget_audit.timed_run") as timed,
    ):
        run = NugetAuditAdapter().run(_ctx(tmp_path, [component]))
    timed.assert_not_called()
    assert run.status == RunStatus.PREREQUISITE_MISSING


def test_nuget_uses_no_restore_and_errors_on_invalid_json(tmp_path: Path):
    project = tmp_path / "Api.csproj"
    project.write_text("<Project />", encoding="utf-8")
    (tmp_path / "packages.lock.json").write_text("{}", encoding="utf-8")
    component = Component(
        id="dotnet:Api.csproj",
        name="Api",
        path=".",
        technology="dotnet",
        ecosystem="nuget",
        evidence=[],
        metadata={
            "project_file": "Api.csproj",
            "resolved_versions_available": True,
        },
    )
    bad = CommandResult(
        argv=["dotnet"],
        returncode=0,
        stdout="not-json",
        stderr="",
        timed_out=False,
        executable_found=True,
    )
    with (
        patch("devsecops_toolkit.adapters.nuget_audit.which", return_value="/usr/bin/dotnet"),
        patch("devsecops_toolkit.adapters.nuget_audit.tool_version", return_value="dotnet"),
        patch("devsecops_toolkit.adapters.nuget_audit.timed_run", return_value=(bad, 10)) as timed,
    ):
        run = NugetAuditAdapter().run(_ctx(tmp_path, [component]))
    assert "--no-restore" in timed.call_args.args[0]
    assert run.status == RunStatus.ERROR


def test_gitleaks_findings_without_report_is_error(tmp_path: Path):
    leaked = CommandResult(
        argv=["gitleaks"],
        returncode=1,
        stdout="",
        stderr="",
        timed_out=False,
        executable_found=True,
    )
    with (
        patch("devsecops_toolkit.adapters.gitleaks.which", return_value="/usr/bin/gitleaks"),
        patch("devsecops_toolkit.adapters.common.run_command", return_value=leaked),
        patch("devsecops_toolkit.adapters.common.tool_version", return_value="gitleaks"),
        patch("devsecops_toolkit.adapters.gitleaks.is_shallow_clone", return_value=False),
    ):
        run = GitleaksAdapter().run(_ctx(tmp_path, []))
    assert run.status == RunStatus.ERROR
