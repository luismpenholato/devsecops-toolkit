import json
from pathlib import Path
from unittest.mock import MagicMock, patch

from devsecops_toolkit.integrations.defectdojo.export import export_generic_findings
from devsecops_toolkit.integrations.defectdojo.sync import sync_report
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
from devsecops_toolkit.reports.dashboard import build_dashboard_payload, load_reports, write_dashboard


def _finding(**kwargs) -> Finding:
    base = dict(
        tool="semgrep",
        category="code",
        severity=Severity.HIGH,
        rule_id="rule-a",
        title="XSS <script>",
        path="src/a.py",
        line=10,
        message="found <b>tag</b>",
        fingerprint="fp-a",
    )
    base.update(kwargs)
    return Finding(**base)


def test_occurrence_pairs_are_preserved(tmp_path: Path):
    f1 = _finding(path="a.py", line=10, fingerprint="fp1")
    f2 = _finding(path="b.py", line=20, rule_id="rule-a", fingerprint="fp2", title="same rule")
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
        runs=[],
        policy=Policy(
            version=1,
            mode="report",
            categories=["code"],
            block_severity=Severity.HIGH,
            required_scanners=[],
        ),
        decision=decision,
        commit="c1",
        project_id="demo",
        branch="main",
    )
    group = report["groupedFindings"][0]
    pairs = {(o["path"], o["line"]) for o in group["occurrences"]}
    assert pairs == {("a.py", 10), ("b.py", 20)}


def test_dashboard_zero_complete_and_partial(tmp_path: Path):
    policy = Policy(
        version=1,
        mode="report",
        categories=["code"],
        block_severity=Severity.HIGH,
        required_scanners=[],
    )
    # Zero findings, incomplete coverage
    write_reports(
        output_dir=tmp_path / "zero",
        root=tmp_path,
        components=[],
        runs=[
            ScannerRun(
                scanner="semgrep",
                category=Category.CODE,
                status=RunStatus.PREREQUISITE_MISSING,
                message="missing",
            )
        ],
        policy=policy,
        decision=PolicyDecision(0, "report", False, ["ok"], [], []),
        commit="c0",
        project_id="orders-api",
        branch="main",
    )
    # Partial findings with incomplete coverage
    finding = _finding()
    write_reports(
        output_dir=tmp_path / "partial",
        root=tmp_path,
        components=[],
        runs=[
            ScannerRun(
                scanner="semgrep",
                category=Category.CODE,
                status=RunStatus.ERROR,
                findings=[finding],
                message="failed after findings",
            )
        ],
        policy=policy,
        decision=PolicyDecision(2, "report", True, ["error"], [finding], []),
        commit="c1",
        project_id="orders-api",
        branch="main",
    )
    # Complete coverage with findings
    write_reports(
        output_dir=tmp_path / "complete",
        root=tmp_path,
        components=[],
        runs=[
            ScannerRun(
                scanner="semgrep",
                category=Category.CODE,
                status=RunStatus.COMPLETED_WITH_FINDINGS,
                findings=[finding],
            )
        ],
        policy=policy,
        decision=PolicyDecision(0, "report", False, ["ok"], [finding], []),
        commit="c2",
        project_id="orders-web",
        branch="main",
    )

    reports = load_reports(tmp_path)
    payload = build_dashboard_payload(reports)
    html = write_dashboard(reports=reports, output_dir=tmp_path / "panel").read_text(encoding="utf-8")
    assert payload["mode"] == "aggregate"
    assert "orders-api" in payload["projects"] and "orders-web" in payload["projects"]
    assert "No applicable checks completed" in html
    # Embedded JSON escapes '<' so scanner titles cannot break out of the data script.
    assert r"XSS \u003cscript>" in html
    assert "<script>alert(1)</script>" not in html
    assert "FAKE_CANARY_VALUE" not in html


def test_secret_not_in_artifacts(tmp_path: Path):
    secret = "FAKE_CANARY_VALUE"
    finding = _finding(
        message=f"password='{secret}'",
        title="secret-detection-rule",
        rule_id="secret-detection-rule",
        fingerprint="fp-secret",
    )
    write_reports(
        output_dir=tmp_path,
        root=tmp_path,
        components=[],
        runs=[
            ScannerRun(
                scanner="gitleaks",
                category=Category.SECRETS,
                status=RunStatus.COMPLETED_WITH_FINDINGS,
                findings=[finding],
            )
        ],
        policy=Policy(
            version=1,
            mode="report",
            categories=["secrets"],
            block_severity=Severity.HIGH,
            required_scanners=[],
        ),
        decision=PolicyDecision(0, "report", False, ["ok"], [finding], []),
        commit="c",
        project_id="demo",
        branch="main",
    )
    report_text = (tmp_path / "report.json").read_text(encoding="utf-8")
    summary = (tmp_path / "summary.md").read_text(encoding="utf-8")
    html = (tmp_path / "dashboard.html").read_text(encoding="utf-8")
    dojo = json.dumps(export_generic_findings(json.loads(report_text)))
    assert secret not in report_text
    assert secret not in summary
    assert secret not in html
    assert secret not in dojo
    assert "secret-detection-rule" in report_text


def test_defectdojo_export_shape(tmp_path: Path):
    finding = _finding(package="left-pad", installed_version="1.0.0", fixed_version="1.0.1")
    report = write_reports(
        output_dir=tmp_path,
        root=tmp_path,
        components=[],
        runs=[],
        policy=Policy(
            version=1,
            mode="report",
            categories=["code"],
            block_severity=Severity.HIGH,
            required_scanners=[],
        ),
        decision=PolicyDecision(0, "report", False, ["ok"], [finding], []),
        commit="deadbeef",
        project_id="orders-api",
        branch="main",
    )
    out = tmp_path / "dojo.json"
    payload = export_generic_findings(report, output=out)
    assert out.is_file()
    assert payload["type"] == "DevSecOps Toolkit"
    assert payload["findings"][0]["severity"] in {"Critical", "High", "Medium", "Low", "Info"}
    assert payload["findings"][0]["unique_id_from_tool"]
    assert "title" in payload["findings"][0]
    assert "description" in payload["findings"][0]


def test_sync_refuses_close_old_on_incomplete(tmp_path: Path):
    finding = _finding()
    report = {
        "target": {"projectId": "orders-api", "branch": "main", "commit": "abc"},
        "coverageStats": {"applicable": 2, "completed": 1},
        "runs": [
            {"scanner": "semgrep", "status": "completed_with_findings"},
            {"scanner": "gitleaks", "status": "prerequisite_missing"},
        ],
        "findings": [finding.to_dict()],
        "toolkitVersion": "0.2.0",
        "generatedAt": "2026-01-01T00:00:00+00:00",
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    config = tmp_path / "dojo.yml"
    config.write_text(
        "\n".join(
            [
                "base_url: http://localhost:8080",
                "product_id: 1",
                "engagement_id: 1",
                "test_id: 9",
                "close_old_findings: true",
            ]
        ),
        encoding="utf-8",
    )
    result = sync_report(report_path=report_path, config_path=config, token="dummy")
    assert result.ok is False
    assert "incomplete" in result.message.lower()


def test_sync_reimport_idempotent_with_mock(tmp_path: Path):
    finding = _finding()
    report = {
        "target": {"projectId": "orders-api", "branch": "main", "commit": "abc"},
        "coverageStats": {"applicable": 1, "completed": 1},
        "runs": [{"scanner": "semgrep", "status": "completed_with_findings"}],
        "findings": [finding.to_dict()],
        "toolkitVersion": "0.2.0",
        "generatedAt": "2026-01-01T00:00:00+00:00",
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")
    config = tmp_path / "dojo.yml"
    config.write_text(
        "\n".join(
            [
                "base_url: http://localhost:8080",
                "product_id: 1",
                "engagement_id: 2",
                "test_id: 55",
                "project_id: orders-api",
                "branch: main",
                "close_old_findings: false",
            ]
        ),
        encoding="utf-8",
    )
    client = MagicMock()
    client.reimport_scan.return_value = {"test": 55}
    client.count_findings.return_value = 1
    with patch(
        "devsecops_toolkit.integrations.defectdojo.sync.DefectDojoClient",
        return_value=client,
    ):
        first = sync_report(report_path=report_path, config_path=config, token="dummy")
        second = sync_report(report_path=report_path, config_path=config, token="dummy")
    assert first.ok and second.ok
    assert first.test_id == second.test_id == 55
    assert first.finding_count == second.finding_count == 1
    assert client.reimport_scan.call_count == 2
    assert client.import_scan.call_count == 0


def test_export_ids_survive_reordering_and_long_shared_fingerprints():
    first = _finding(fingerprint="x" * 510, line=7).to_dict()
    second = _finding(fingerprint="x" * 510, line=42).to_dict()

    def ids(items):
        return {row["line"]: row["unique_id_from_tool"] for row in
                export_generic_findings({"findings": items})["findings"]}

    assert ids([first, second]) == ids([second, first])
    assert len(set(ids([first, second]).values())) == 2


def test_dashboard_compares_previous_run_of_selected_branch():
    def report(branch, commit):
        return {"target": {"projectId": "api", "branch": branch, "commit": commit},
                "generatedAt": commit, "coverageStats": {"applicable": 1, "completed": 1},
                "coverage": [{"scanner": "semgrep", "status": "completed_clean"}]}

    payload = build_dashboard_payload([report("main", "1"), report("dev", "2"), report("main", "3")])
    rows = {row["currentId"]: row for row in payload["comparisons"]}
    assert rows["api|main|3|3"]["baselineId"] == "api|main|1|1"
    assert rows["api|dev|2|2"]["status"] == "current_only"


def test_pinned_test_rejects_foreign_branch_before_post(tmp_path):
    source = tmp_path / "report.json"
    source.write_text(json.dumps({"target": {"projectId": "api", "branch": "dev"}}), encoding="utf-8")
    cfg = tmp_path / "dojo.yml"
    cfg.write_text("base_url: http://localhost:8080\nproduct_id: 1\nengagement_id: 1\ntest_id: 5\n"
                   "project_id: api\nbranch: main\n")
    with patch("devsecops_toolkit.integrations.defectdojo.sync.DefectDojoClient") as client:
        result = sync_report(report_path=source, config_path=cfg, token="fixture")
        assert not result.ok and result.error_kind == "config_error"
        client.assert_not_called()
