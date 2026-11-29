from pathlib import Path

from devsecops_toolkit.models import Category, Policy, RunStatus, ScannerRun, Severity
from devsecops_toolkit.policy.evaluator import PolicyDecision
from devsecops_toolkit.reports.builder import write_reports


def test_summary_highlights_zero_completed_checks(tmp_path: Path):
    runs = [
        ScannerRun(
            scanner="semgrep",
            category=Category.CODE,
            status=RunStatus.PREREQUISITE_MISSING,
            message="missing",
        ),
        ScannerRun(
            scanner="bandit",
            category=Category.CODE,
            status=RunStatus.NOT_APPLICABLE,
            message="n/a",
        ),
    ]
    policy = Policy(
        version=1,
        mode="report",
        categories=["code"],
        block_severity=Severity.HIGH,
        required_scanners=[],
    )
    decision = PolicyDecision(
        exit_code=0,
        mode="report",
        blocked=False,
        reasons=["execution completed according to policy"],
        active_findings=[],
        suppressed_findings=[],
    )
    report = write_reports(
        output_dir=tmp_path,
        root=tmp_path,
        components=[],
        runs=runs,
        policy=policy,
        decision=decision,
        commit=None,
    )
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert report["coverageStats"]["completed"] == 0
    assert "No applicable checks completed" in summary
    assert "0 of 1 applicable checks completed" in summary
    assert "Policy decision" in summary
