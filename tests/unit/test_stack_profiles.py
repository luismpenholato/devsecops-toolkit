import json
from pathlib import Path

from devsecops_toolkit.detect import detect_components, selected_scanners
from devsecops_toolkit.reports.sarif import write_sarif


def test_detects_angular_version_and_profile(tmp_path: Path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"@angular/core": "^7.2.16"}}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    components = detect_components(tmp_path)
    angular = next(item for item in components if item.technology == "angular")
    assert angular.metadata["framework_version"] == "^7.2.16"
    assert angular.metadata["profile"] == "angular7"
    assert "trivy-fs" in selected_scanners(components)["angular7"]
    assert "npm-audit" in selected_scanners(components)["angular7"]


def test_yarn_project_uses_trivy_without_npm_audit(tmp_path: Path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"react": "18.0.0"}}), encoding="utf-8")
    (tmp_path / "yarn.lock").write_text("# yarn lockfile v1", encoding="utf-8")
    components = detect_components(tmp_path)
    scanners = selected_scanners(components)["react"]
    assert "trivy-fs" in scanners
    assert "npm-audit" not in scanners


def test_python_lockfile_profiles_use_trivy_and_requirements_use_pip_audit(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
    (tmp_path / "poetry.lock").write_text("[[package]]\nname = 'demo'\n", encoding="utf-8")
    components = detect_components(tmp_path)
    scanners = selected_scanners(components)["python"]
    assert "trivy-fs" in scanners
    assert "pip-audit" not in scanners

    req_root = tmp_path / "requirements-app"
    req_root.mkdir()
    (req_root / "requirements.txt").write_text("requests==2.32.0\n", encoding="utf-8")
    req_components = detect_components(req_root)
    req_scanners = selected_scanners(req_components)["python"]
    assert "pip-audit" in req_scanners


def test_detects_dotnet_target_framework(tmp_path: Path):
    csproj = "<Project><PropertyGroup><TargetFramework>netcoreapp2.1</TargetFramework></PropertyGroup></Project>"
    (tmp_path / "Legacy.csproj").write_text(csproj, encoding="utf-8")
    components = detect_components(tmp_path)
    dotnet = next(item for item in components if item.technology == "dotnet")
    assert dotnet.metadata["target_framework"] == "netcoreapp2.1"
    assert dotnet.metadata["profile"] == "dotnet21"


def test_detects_dax_as_powerbi_component(tmp_path: Path):
    (tmp_path / "sales.dax").write_text("EVALUATE SUMMARIZECOLUMNS()", encoding="utf-8")
    components = detect_components(tmp_path)
    powerbi = next(item for item in components if item.technology == "powerbi-dax")
    assert powerbi.metadata["profile"] == "powerbi-dax"
    assert selected_scanners(components)["powerbi-dax"] == ["gitleaks", "dax-safety"]


def test_exports_sarif(tmp_path: Path):
    output = write_sarif(
        {
            "toolkitVersion": "test",
            "findings": [{"rule_id": "CVE-1", "title": "Example", "severity": "high", "path": "a.cs", "line": 4}],
        },
        tmp_path / "report.sarif",
    )
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["results"][0]["ruleId"] == "CVE-1"
