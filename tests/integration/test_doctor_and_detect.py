"""CLI / optional real-scanner checks.

Default suite stays offline. The optional npm smoke is marked and skipped unless
RUN_LIVE_SCANNERS=1 and npm is on PATH.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from devsecops_toolkit.cli import main
from devsecops_toolkit.doctor import collect_doctor_report
from devsecops_toolkit.process import which

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "monorepo"


def test_doctor_reports_scanner_inventory():
    report = collect_doctor_report()
    assert report["summary"]["total"] >= 10
    names = {s["scanner"] for s in report["scanners"]}
    assert "semgrep" in names
    assert "gitleaks" in names


def test_cli_detect_json():
    assert main(["detect", "--path", str(FIXTURE), "--json"]) == 0


@pytest.mark.integration
def test_optional_live_npm_smoke(tmp_path: Path):
    if os.environ.get("RUN_LIVE_SCANNERS") != "1":
        pytest.skip("set RUN_LIVE_SCANNERS=1 to enable live scanner smoke")
    if which("npm") is None:
        pytest.skip("npm not available")
    frontend = FIXTURE / "frontend"
    out = tmp_path / "out"
    code = main(["scan", "--path", str(frontend), "--output", str(out)])
    assert code in {0, 1, 2}
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    summary = (out / "summary.md").read_text(encoding="utf-8")
    npm_runs = [r for r in report.get("runs", []) if r.get("scanner") == "npm-audit"]
    assert npm_runs, "npm-audit must appear in runs when npm is available"
    status = npm_runs[0].get("status")
    assert status in {
        "completed_clean",
        "completed_with_findings",
        "error",
        "prerequisite_missing",
    }
    assert status != "not_applicable"
    assert "Coverage" in summary
    if status.startswith("completed"):
        assert report["coverageStats"]["completed"] >= 1
