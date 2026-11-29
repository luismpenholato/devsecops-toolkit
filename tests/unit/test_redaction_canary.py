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
from devsecops_toolkit.reports.redaction import REDACTED, redact_text, sanitize_data

CANARY = "FAKE_CANARY_VALUE"
RULE_ID = "secret-detection-rule"


def test_single_quoted_password_assignment_is_fully_redacted():
    text = f"password='{CANARY}'"
    out = redact_text(text)
    assert CANARY not in out
    assert REDACTED in out
    assert "password=" in out or "password='" in out


def test_rule_identifier_is_preserved():
    assert redact_text(RULE_ID) == RULE_ID
    assert sanitize_data({"rule_id": RULE_ID, "password": CANARY}) == {
        "rule_id": RULE_ID,
        "password": REDACTED,
    }


def test_published_files_drop_canary_keep_rule(tmp_path: Path):
    finding = Finding(
        tool="gitleaks",
        category="secrets",
        severity=Severity.HIGH,
        rule_id=RULE_ID,
        title=RULE_ID,
        path="config.env",
        line=3,
        message=f"password='{CANARY}'",
        extra={"note": f"token=\"{CANARY}\""},
    )
    runs = [
        ScannerRun(
            scanner="gitleaks",
            category=Category.SECRETS,
            status=RunStatus.COMPLETED_WITH_FINDINGS,
            findings=[finding],
        )
    ]
    policy = Policy(
        version=1,
        mode="report",
        categories=["secrets"],
        block_severity=Severity.HIGH,
        required_scanners=[],
    )
    decision = PolicyDecision(
        exit_code=0,
        mode="report",
        blocked=False,
        reasons=["ok"],
        active_findings=[finding],
        suppressed_findings=[],
    )
    write_reports(
        output_dir=tmp_path,
        root=tmp_path,
        components=[],
        runs=runs,
        policy=policy,
        decision=decision,
        commit="abc123",
    )
    report = (tmp_path / "report.json").read_text(encoding="utf-8")
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert CANARY not in report
    assert CANARY not in summary
    assert RULE_ID in report
    assert RULE_ID in summary
