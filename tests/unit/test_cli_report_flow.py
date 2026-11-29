import json
from pathlib import Path

from devsecops_toolkit.cli import main


def test_cli_scan_writes_sanitized_reports_for_fixture(tmp_path: Path):
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "python_app"
    out = tmp_path / "reports"
    code = main(["scan", "--path", str(fixture), "--output", str(out)])
    assert code in {0, 1, 2}
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    summary = (out / "summary.md").read_text(encoding="utf-8")
    assert report["schemaVersion"].startswith("1.")
    assert "coverageStats" in report
    assert "completed" in report["coverageStats"]
    assert "decision" in report
    assert "exitCode" in report["decision"]
    assert "findings" in report
    assert "groupedFindings" in report
    assert "runs" in report
    assert "Coverage" in summary
    assert "Policy decision" in summary
    assert "- Commit:" in summary
    assert "target" in report and "commit" in report["target"]
    assert "projectId" in report["target"]
    assert (out / "dashboard.html").is_file()
    assert not (out / "diagnostics").exists()
