from pathlib import Path
from unittest.mock import patch

from devsecops_toolkit.adapters.base import AdapterContext
from devsecops_toolkit.adapters.gitleaks import GitleaksAdapter
from devsecops_toolkit.adapters.nuget_audit import NugetAuditAdapter
from devsecops_toolkit.adapters.semgrep import SemgrepAdapter
from devsecops_toolkit.models import Component, Policy, RunStatus, Severity
from devsecops_toolkit.process import CommandResult


def _policy() -> Policy:
    return Policy(
        version=1,
        mode="report",
        categories=["code", "dependencies", "secrets"],
        block_severity=Severity.HIGH,
        required_scanners=[],
        scanner_timeout_seconds=5,
    )


def _ctx(tmp_path: Path, components: list[Component]) -> AdapterContext:
    return AdapterContext(
        root=tmp_path,
        output_dir=tmp_path / "out",
        components=components,
        policy=_policy(),
        timeout_seconds=5,
        extra={},
    )


def test_semgrep_results_null_is_error(tmp_path: Path):
    py = Component(
        id="py:a", name="a", path=".", technology="python", ecosystem="pypi", evidence=[]
    )
    payload = CommandResult(
        argv=["semgrep"],
        returncode=0,
        stdout='{"results": null}',
        stderr="",
        timed_out=False,
        executable_found=True,
    )
    with (
        patch("devsecops_toolkit.adapters.semgrep.which", return_value="/bin/semgrep"),
        patch("devsecops_toolkit.adapters.common.run_command", return_value=payload),
        patch("devsecops_toolkit.adapters.common.tool_version", return_value="semgrep"),
    ):
        run = SemgrepAdapter().run(_ctx(tmp_path, [py]))
    assert run.status == RunStatus.ERROR
    assert "null" in (run.message or "")


def test_nuget_exit_2_empty_projects_is_error(tmp_path: Path):
    (tmp_path / "Api.csproj").write_text("<Project />", encoding="utf-8")
    (tmp_path / "packages.lock.json").write_text("{}", encoding="utf-8")
    component = Component(
        id="dotnet:Api.csproj",
        name="Api",
        path=".",
        technology="dotnet",
        ecosystem="nuget",
        evidence=[],
        metadata={"project_file": "Api.csproj", "resolved_versions_available": True},
    )
    payload = CommandResult(
        argv=["dotnet"],
        returncode=2,
        stdout='{"projects": []}',
        stderr="",
        timed_out=False,
        executable_found=True,
    )
    with (
        patch("devsecops_toolkit.adapters.nuget_audit.which", return_value="/bin/dotnet"),
        patch("devsecops_toolkit.adapters.nuget_audit.tool_version", return_value="dotnet"),
        patch("devsecops_toolkit.adapters.nuget_audit.timed_run", return_value=(payload, 5)),
    ):
        run = NugetAuditAdapter().run(_ctx(tmp_path, [component]))
    assert run.status == RunStatus.ERROR
    assert run.component_results[0]["status"] == "error"


def test_nuget_monorepo_partial_not_completed(tmp_path: Path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "A.csproj").write_text("<Project />", encoding="utf-8")
    (tmp_path / "b" / "B.csproj").write_text("<Project />", encoding="utf-8")
    (tmp_path / "a" / "packages.lock.json").write_text("{}", encoding="utf-8")
    ok = Component(
        id="dotnet:a/A.csproj",
        name="A",
        path="a",
        technology="dotnet",
        ecosystem="nuget",
        evidence=[],
        metadata={"project_file": "a/A.csproj", "resolved_versions_available": True},
    )
    missing = Component(
        id="dotnet:b/B.csproj",
        name="B",
        path="b",
        technology="dotnet",
        ecosystem="nuget",
        evidence=[],
        metadata={"project_file": "b/B.csproj", "resolved_versions_available": False},
    )
    payload = CommandResult(
        argv=["dotnet"],
        returncode=0,
        stdout='{"projects":[{"frameworks":[]}]}',
        stderr="",
        timed_out=False,
        executable_found=True,
    )
    with (
        patch("devsecops_toolkit.adapters.nuget_audit.which", return_value="/bin/dotnet"),
        patch("devsecops_toolkit.adapters.nuget_audit.tool_version", return_value="dotnet"),
        patch("devsecops_toolkit.adapters.nuget_audit.timed_run", return_value=(payload, 5)),
    ):
        run = NugetAuditAdapter().run(_ctx(tmp_path, [ok, missing]))
    assert run.status == RunStatus.ERROR
    statuses = {r["path"]: r["status"] for r in run.component_results}
    assert statuses["a"] == "completed"
    assert statuses["b"] == "prerequisite_missing"


def test_gitleaks_exit_1_empty_list_is_error(tmp_path: Path):
    payload = CommandResult(
        argv=["gitleaks"],
        returncode=1,
        stdout="",
        stderr="",
        timed_out=False,
        executable_found=True,
    )

    class _Tmp:
        def __init__(self, *args, **kwargs):
            self.path = tmp_path / "gitleaks-tmp"
            self.path.mkdir(exist_ok=True)
            (self.path / "gitleaks.json").write_text("[]", encoding="utf-8")

        def __enter__(self):
            return str(self.path)

        def __exit__(self, *args):
            return False

    with (
        patch("devsecops_toolkit.adapters.gitleaks.which", return_value="/bin/gitleaks"),
        patch("devsecops_toolkit.adapters.common.run_command", return_value=payload),
        patch("devsecops_toolkit.adapters.common.tool_version", return_value="gitleaks"),
        patch("devsecops_toolkit.adapters.gitleaks.is_shallow_clone", return_value=False),
        patch("devsecops_toolkit.adapters.gitleaks.tempfile.TemporaryDirectory", _Tmp),
    ):
        run = GitleaksAdapter().run(_ctx(tmp_path, []))
    assert run.status == RunStatus.ERROR
    assert "no usable records" in (run.message or "")
