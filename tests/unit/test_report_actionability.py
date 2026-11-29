from pathlib import Path

from devsecops_toolkit.models import (
    Category,
    Finding,
    Policy,
    RunStatus,
    ScannerRun,
    Severity,
)
from devsecops_toolkit.policy.evaluator import PolicyDecision
from devsecops_toolkit.reports.builder import write_reports


def _policy() -> Policy:
    return Policy(
        version=1,
        mode="report",
        categories=["code", "dependencies", "secrets"],
        block_severity=Severity.HIGH,
        required_scanners=[],
    )


def test_partial_findings_visible_when_no_scanner_completed(tmp_path: Path):
    finding = Finding(
        tool="nuget-audit",
        category="dependencies",
        severity=Severity.HIGH,
        rule_id="CVE-2024-0001",
        title="pkg",
        path="backend",
        package="Newtonsoft.Json",
        installed_version="12.0.0",
        component="dotnet:backend",
    )
    runs = [
        ScannerRun(
            scanner="nuget-audit",
            category=Category.DEPENDENCIES,
            status=RunStatus.ERROR,
            findings=[finding],
            message="completed:backend; incomplete:frontend",
            component_results=[
                {"component": "dotnet:backend", "path": "backend", "status": "completed", "detail": "ok"},
                {
                    "component": "dotnet:frontend",
                    "path": "frontend",
                    "status": "prerequisite_missing",
                    "detail": "missing restore data",
                },
            ],
        )
    ]
    decision = PolicyDecision(
        exit_code=2,
        mode="report",
        blocked=True,
        reasons=["one or more scanners failed with an execution error"],
        active_findings=[finding],
        suppressed_findings=[],
    )
    report = write_reports(
        output_dir=tmp_path,
        root=tmp_path / "sample-app",
        components=[],
        runs=runs,
        policy=_policy(),
        decision=decision,
        commit="deadbeef",
    )
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert report["coverageStats"]["completed"] == 0
    assert "CVE-2024-0001" in summary
    assert "Newtonsoft.Json@12.0.0" in summary
    assert "backend" in summary
    assert "No applicable checks completed" in summary


def test_group_same_advisory_keep_distinct_advisories(tmp_path: Path):
    shared = dict(
        category="dependencies",
        package="left-pad",
        installed_version="1.0.0",
        component="js:app",
    )
    f1 = Finding(
        tool="npm-audit", rule_id="CVE-1", title="a", severity=Severity.HIGH, **shared
    )
    f2 = Finding(
        tool="trivy-fs", rule_id="CVE-1", title="a", severity=Severity.CRITICAL, **shared
    )
    f3 = Finding(
        tool="npm-audit", rule_id="CVE-2", title="b", severity=Severity.HIGH, **shared
    )
    decision = PolicyDecision(
        exit_code=0,
        mode="report",
        blocked=False,
        reasons=["ok"],
        active_findings=[f1, f2, f3],
        suppressed_findings=[],
    )
    report = write_reports(
        output_dir=tmp_path,
        root=tmp_path,
        components=[],
        runs=[],
        policy=_policy(),
        decision=decision,
        commit=None,
    )
    groups = report["groupedFindings"]
    assert len(groups) == 2
    cve1 = next(g for g in groups if g["ruleId"] == "CVE-1")
    assert set(cve1["sources"]) == {"npm-audit", "trivy-fs"}
    assert cve1["severity"] == "critical"


def test_keep_scanner_outputs_writes_diagnostics_locally(tmp_path: Path):
    from devsecops_toolkit.adapters.common import write_raw

    out = tmp_path / "out"
    out.mkdir()
    write_raw(out, "semgrep", "semgrep.json", '{"password":"x"}', enabled=True)
    assert (out / "diagnostics" / "semgrep" / "semgrep.json").is_file()
