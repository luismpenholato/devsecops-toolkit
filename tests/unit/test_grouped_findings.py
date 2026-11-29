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


def test_duplicate_vulnerability_is_grouped(tmp_path: Path):
    f1 = Finding(
        tool="npm-audit",
        category="dependencies",
        severity=Severity.HIGH,
        rule_id="CVE-2024-0001",
        title="pkg",
        package="left-pad",
        installed_version="1.0.0",
        component="js:a",
    )
    f2 = Finding(
        tool="trivy-fs",
        category="dependencies",
        severity=Severity.HIGH,
        rule_id="CVE-2024-0001",
        title="pkg",
        package="left-pad",
        installed_version="1.0.0",
        component="js:a",
        fixed_version="1.0.1",
    )
    runs = [
        ScannerRun(
            scanner="npm-audit",
            category=Category.DEPENDENCIES,
            status=RunStatus.COMPLETED_WITH_FINDINGS,
            findings=[f1],
        ),
        ScannerRun(
            scanner="trivy-fs",
            category=Category.DEPENDENCIES,
            status=RunStatus.COMPLETED_WITH_FINDINGS,
            findings=[f2],
        ),
    ]
    policy = Policy(
        version=1,
        mode="report",
        categories=["dependencies"],
        block_severity=Severity.HIGH,
        required_scanners=[],
    )
    decision = PolicyDecision(
        exit_code=0,
        mode="report",
        blocked=False,
        reasons=["ok"],
        active_findings=[f1, f2],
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
    assert len(report["groupedFindings"]) == 1
    group = report["groupedFindings"][0]
    assert set(group["sources"]) == {"npm-audit", "trivy-fs"}
    assert group["fixedVersion"] == "1.0.1"
