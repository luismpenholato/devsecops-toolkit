from pathlib import Path

from devsecops_toolkit.adapters.base import AdapterContext
from devsecops_toolkit.adapters.zap_import import ZapImportAdapter, zap_severity
from devsecops_toolkit.integrations.defectdojo.export import export_generic_findings
from devsecops_toolkit.models import Policy, RunStatus, Severity
from devsecops_toolkit.policy.evaluator import PolicyDecision
from devsecops_toolkit.reports.builder import write_reports

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "zap" / "sample-zap.json"


def test_zap_riskcode_2_maps_to_medium():
    assert zap_severity({"riskcode": "2", "riskdesc": "Medium (High)"}) == Severity.MEDIUM
    assert zap_severity({"riskdesc": "Medium (High)"}) == Severity.MEDIUM
    assert zap_severity({"riskcode": "0"}) == Severity.INFO
    assert zap_severity({"riskcode": "3"}) == Severity.HIGH


def test_zap_10020_title_and_medium_in_four_outputs(tmp_path: Path):
    zap_path = tmp_path / "zap.json"
    zap_path.write_text(FIXTURE.read_text(encoding="utf-8"), encoding="utf-8")
    ctx = AdapterContext(
        root=tmp_path,
        output_dir=tmp_path / "out",
        components=[],
        policy=Policy(
            version=1,
            mode="report",
            categories=["runtime"],
            block_severity=Severity.HIGH,
            required_scanners=[],
        ),
        timeout_seconds=5,
        extra={"zap_report": str(zap_path)},
    )
    run = ZapImportAdapter().run(ctx)
    assert run.status == RunStatus.COMPLETED_WITH_FINDINGS
    assert len(run.findings) == 2
    assert all(f.severity == Severity.MEDIUM for f in run.findings)
    assert all(f.title == "Missing Anti-clickjacking Header" for f in run.findings)
    assert all(f.rule_id == "10020" for f in run.findings)
    assert {f.path for f in run.findings} == {
        "https://orders-api.example.local/login",
        "https://orders-api.example.local/home",
    }
    # File/line (URI) pairs stay attached to each occurrence
    by_path = {f.path: f for f in run.findings}
    assert by_path["https://orders-api.example.local/login"].extra["instance_index"] == 0
    assert by_path["https://orders-api.example.local/home"].extra["instance_index"] == 1

    decision = PolicyDecision(
        exit_code=0,
        mode="report",
        blocked=False,
        reasons=["ok"],
        active_findings=run.findings,
        suppressed_findings=[],
    )
    out = tmp_path / "reports"
    report = write_reports(
        output_dir=out,
        root=tmp_path,
        components=[],
        runs=[run],
        policy=ctx.policy,
        decision=decision,
        commit="abc123",
        project_id="orders-api",
        branch="main",
    )
    summary = (out / "summary.md").read_text(encoding="utf-8")
    html = (out / "dashboard.html").read_text(encoding="utf-8")
    dojo = export_generic_findings(report)

    assert report["findings"][0]["severity"] == "medium"
    assert "Missing Anti-clickjacking Header" in summary
    assert "medium" in summary.lower()
    assert "10020" in summary
    assert "Missing Anti-clickjacking Header" in html
    assert '"severity": "medium"' in html or "medium" in html
    assert dojo["findings"][0]["title"] == "Missing Anti-clickjacking Header"
    assert dojo["findings"][0]["severity"] == "Medium"
    assert dojo["findings"][0]["vuln_id_from_tool"] == "10020"
