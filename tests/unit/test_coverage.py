import json
from pathlib import Path

from devsecops_toolkit.coverage import detect_js, verify_js, verify_nuget


def test_detect_js_prefers_npm_when_lockfiles_conflict(tmp_path: Path):
    (tmp_path / "package.json").write_text("{}", encoding="utf-8")
    (tmp_path / "yarn.lock").write_text("# yarn", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    result = detect_js(tmp_path)
    assert result["scanner"] == "npm-audit"
    assert result["lockfile"] == "package-lock.json"


def test_verify_js_requires_lockfile_evidence(tmp_path: Path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "yarn.lock").write_text("# yarn", encoding="utf-8")
    report = {"runs": [{"scanner": "trivy-fs", "status": "completed_clean", "findings": []}]}
    result = verify_js(report, detect_js(app), tmp_path)
    assert result["ok"] is False
    assert result["needs_trivy_evidence_probe"] is True


def test_verify_js_accepts_native_trivy_evidence(tmp_path: Path):
    app = tmp_path / "app"
    app.mkdir()
    (app / "yarn.lock").write_text("# yarn", encoding="utf-8")
    native = tmp_path / "trivy.json"
    native.write_text(json.dumps({"Results": [{"Type": "yarn", "Target": "yarn.lock"}]}), encoding="utf-8")
    report = {"runs": [{"scanner": "trivy-fs", "status": "completed_clean", "findings": []}]}
    result = verify_js(report, detect_js(app), tmp_path, native)
    assert result["ok"] is True


def test_verify_nuget_reports_pending_components():
    report = {
        "runs": [{
            "scanner": "nuget-audit",
            "status": "completed_with_findings",
            "componentResults": [{"path": "Api.csproj", "status": "prerequisite_missing", "detail": "restore missing"}],
        }]
    }
    result = verify_nuget(report)
    assert result["ok"] is False
    assert "Api.csproj" in result["detail"]
