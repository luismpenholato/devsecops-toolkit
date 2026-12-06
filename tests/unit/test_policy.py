from datetime import date, timedelta

import pytest

from devsecops_toolkit.models import (
    Category,
    ExceptionRule,
    Finding,
    Policy,
    RunStatus,
    ScannerRun,
    Severity,
)
from devsecops_toolkit.policy.evaluator import evaluate_policy
from devsecops_toolkit.policy.loader import load_policy


def _finding(severity: Severity = Severity.HIGH, rule_id: str = "R1") -> Finding:
    return Finding(
        tool="semgrep",
        category="code",
        severity=severity,
        rule_id=rule_id,
        title=rule_id,
        path="a.py",
        fingerprint=f"fp-{rule_id}",
    )


def test_default_policy_is_report_mode():
    policy = load_policy()
    assert policy.mode == "report"


@pytest.mark.parametrize(
    ("mode", "expected_exit"),
    [
        ("report", 0),
        ("enforce", 1),
    ],
    ids=["report-allows-high", "enforce-blocks-high"],
)
def test_mode_exit_code_for_high_findings(mode: str, expected_exit: int):
    policy = Policy(
        version=1,
        mode=mode,
        categories=["code"],
        block_severity=Severity.HIGH,
        required_scanners=[],
    )
    runs = [
        ScannerRun(
            scanner="semgrep",
            category=Category.CODE,
            status=RunStatus.COMPLETED_WITH_FINDINGS,
            findings=[_finding()],
        )
    ]
    decision = evaluate_policy(policy, runs)
    assert decision.exit_code == expected_exit


def test_execution_error_takes_precedence():
    policy = Policy(
        version=1,
        mode="enforce",
        categories=["code"],
        block_severity=Severity.HIGH,
        required_scanners=[],
    )
    runs = [
        ScannerRun(
            scanner="semgrep",
            category=Category.CODE,
            status=RunStatus.ERROR,
            findings=[_finding()],
        )
    ]
    decision = evaluate_policy(policy, runs)
    assert decision.exit_code == 2


def test_expired_exception_does_not_suppress():
    yesterday = (date.today() - timedelta(days=1)).isoformat()
    policy = Policy(
        version=1,
        mode="enforce",
        categories=["code"],
        block_severity=Severity.HIGH,
        required_scanners=[],
        exceptions=[
            ExceptionRule(
                rule_id="R1",
                tool="semgrep",
                justification="temporary",
                expires_on=yesterday,
            )
        ],
    )
    runs = [
        ScannerRun(
            scanner="semgrep",
            category=Category.CODE,
            status=RunStatus.COMPLETED_WITH_FINDINGS,
            findings=[_finding()],
        )
    ]
    decision = evaluate_policy(policy, runs)
    assert decision.exit_code == 1
    assert len(decision.active_findings) == 1


def test_active_exception_suppresses():
    tomorrow = (date.today() + timedelta(days=1)).isoformat()
    policy = Policy(
        version=1,
        mode="enforce",
        categories=["code"],
        block_severity=Severity.HIGH,
        required_scanners=[],
        exceptions=[
            ExceptionRule(
                rule_id="R1",
                tool="semgrep",
                justification="accepted risk",
                expires_on=tomorrow,
            )
        ],
    )
    runs = [
        ScannerRun(
            scanner="semgrep",
            category=Category.CODE,
            status=RunStatus.COMPLETED_WITH_FINDINGS,
            findings=[_finding()],
        )
    ]
    decision = evaluate_policy(policy, runs)
    assert decision.exit_code == 0
    assert len(decision.suppressed_findings) == 1


def test_package_exception_does_not_suppress_finding_without_package():
    tomorrow = (date.today() + timedelta(days=1)).isoformat()
    finding = Finding(
        tool="semgrep",
        category="code",
        severity=Severity.HIGH,
        rule_id="R1",
        title="R1",
        path="a.py",
        package=None,
        fingerprint="fp-R1",
    )
    policy = Policy(
        version=1,
        mode="enforce",
        categories=["code"],
        block_severity=Severity.HIGH,
        required_scanners=[],
        exceptions=[
            ExceptionRule(
                package="left-pad",
                justification="accepted for left-pad only",
                expires_on=tomorrow,
            )
        ],
    )
    runs = [
        ScannerRun(
            scanner="semgrep",
            category=Category.CODE,
            status=RunStatus.COMPLETED_WITH_FINDINGS,
            findings=[finding],
        )
    ]
    decision = evaluate_policy(policy, runs)
    assert len(decision.active_findings) == 1
    assert decision.suppressed_findings == []
    assert decision.exit_code == 1


def test_path_exception_does_not_suppress_finding_without_path():
    tomorrow = (date.today() + timedelta(days=1)).isoformat()
    finding = Finding(
        tool="trivy-fs",
        category="dependencies",
        severity=Severity.HIGH,
        rule_id="CVE-1",
        title="CVE-1",
        path=None,
        package="left-pad",
        installed_version="1.0.0",
        fingerprint="fp-cve",
    )
    policy = Policy(
        version=1,
        mode="enforce",
        categories=["dependencies"],
        block_severity=Severity.HIGH,
        required_scanners=[],
        exceptions=[
            ExceptionRule(
                path="frontend/package-lock.json",
                justification="accepted only for that lockfile path",
                expires_on=tomorrow,
            )
        ],
    )
    runs = [
        ScannerRun(
            scanner="trivy-fs",
            category=Category.DEPENDENCIES,
            status=RunStatus.COMPLETED_WITH_FINDINGS,
            findings=[finding],
        )
    ]
    decision = evaluate_policy(policy, runs)
    assert len(decision.active_findings) == 1
    assert decision.suppressed_findings == []


def test_package_exception_suppresses_matching_package_only():
    tomorrow = (date.today() + timedelta(days=1)).isoformat()
    matched = Finding(
        tool="npm-audit",
        category="dependencies",
        severity=Severity.HIGH,
        rule_id="CVE-1",
        title="left-pad",
        package="left-pad",
        installed_version="1.0.0",
        fingerprint="fp-1",
    )
    other = Finding(
        tool="npm-audit",
        category="dependencies",
        severity=Severity.HIGH,
        rule_id="CVE-2",
        title="other",
        package="other-lib",
        installed_version="2.0.0",
        fingerprint="fp-2",
    )
    policy = Policy(
        version=1,
        mode="enforce",
        categories=["dependencies"],
        block_severity=Severity.HIGH,
        required_scanners=[],
        exceptions=[
            ExceptionRule(
                package="left-pad",
                justification="accepted risk for left-pad",
                expires_on=tomorrow,
            )
        ],
    )
    runs = [
        ScannerRun(
            scanner="npm-audit",
            category=Category.DEPENDENCIES,
            status=RunStatus.COMPLETED_WITH_FINDINGS,
            findings=[matched, other],
        )
    ]
    decision = evaluate_policy(policy, runs)
    assert len(decision.suppressed_findings) == 1
    assert decision.suppressed_findings[0].package == "left-pad"
    assert len(decision.active_findings) == 1
    assert decision.active_findings[0].package == "other-lib"


def test_enforce_mode_requires_detected_stack_scanners():
    policy = Policy(
        version=1,
        mode="enforce",
        categories=["code", "dependencies"],
        block_severity=Severity.HIGH,
        required_scanners=[],
    )
    runs = [
        ScannerRun(
            scanner="semgrep",
            category=Category.CODE,
            status=RunStatus.COMPLETED_CLEAN,
        )
    ]
    decision = evaluate_policy(policy, runs, expected_scanners=["semgrep", "npm-audit"])
    assert decision.exit_code == 1
    assert "npm-audit" in " ".join(decision.reasons)
