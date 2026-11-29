import json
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
from devsecops_toolkit.reports.redaction import REDACTED, sanitize_data, sanitize_json_text

SECRET = "VALOR_FICTICIO"


def test_sanitize_json_object_password_field():
    raw = json.dumps({"password": SECRET, "safe": "ok"})
    cleaned = sanitize_json_text(raw)
    assert SECRET not in cleaned
    assert REDACTED in cleaned
    data = json.loads(cleaned)
    assert data["password"] == REDACTED
    assert data["safe"] == "ok"


def test_sanitize_nested_list_and_dict():
    payload = {
        "results": [
            {"rule": "generic-secret", "extra": {"token": SECRET, "path": "a.py"}},
        ]
    }
    cleaned = sanitize_data(payload)
    assert cleaned["results"][0]["extra"]["token"] == REDACTED
    assert cleaned["results"][0]["extra"]["path"] == "a.py"
    assert cleaned["results"][0]["rule"] == "generic-secret"


def test_published_reports_redact_nested_secret(tmp_path: Path):
    finding = Finding(
        tool="gitleaks",
        category="secrets",
        severity=Severity.HIGH,
        rule_id="generic-password",
        title="password",
        path="config.env",
        message=f"password {SECRET}",
        extra={"password": SECRET, "nested": {"token": SECRET}},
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
        commit=None,
    )
    report = (tmp_path / "report.json").read_text(encoding="utf-8")
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    assert SECRET not in report
    assert SECRET not in summary
    assert not (tmp_path / "scanners").exists()
    assert not (tmp_path / "diagnostics").exists()
