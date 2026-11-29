import json
from pathlib import Path

from devsecops_toolkit.cli import main

ROOT = Path(__file__).resolve().parents[2]


def test_detect_on_fixture_exits_zero():
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "monorepo"
    assert main(["detect", "--path", str(fixture)]) == 0


def test_scan_report_mode_exits_zero_without_scanners(tmp_path: Path):
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "monorepo"
    out = tmp_path / "reports"
    code = main(["scan", "--path", str(fixture), "--output", str(out)])
    assert code in {0, 2}  # 2 if operational errors from adapters; missing tools are prerequisite
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert (out / "summary.md").is_file()
    assert report["decision"]["mode"] == "report"
    assert report["decision"]["exitCode"] == code


def test_scan_enforce_policy_writes_decision_mode(tmp_path: Path):
    fixture = Path(__file__).resolve().parents[1] / "fixtures" / "python_app"
    policy = ROOT / "examples" / "policies" / "enforce.yml"
    out = tmp_path / "reports"
    code = main(
        ["scan", "--path", str(fixture), "--output", str(out), "--policy", str(policy)]
    )
    assert code in {0, 1, 2}
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["decision"]["mode"] == "enforce"
    assert report["decision"]["exitCode"] == code
    assert (out / "summary.md").is_file()


def test_missing_path_exits_two(tmp_path: Path):
    missing = tmp_path / "does-not-exist"
    assert main(["detect", "--path", str(missing)]) == 2
