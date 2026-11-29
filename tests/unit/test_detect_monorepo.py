from pathlib import Path

from devsecops_toolkit.detect import detect_components

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "monorepo"


def test_detects_dotnet_and_angular_separately():
    components = detect_components(FIXTURE)
    techs = {c.technology for c in components}
    paths = {c.path for c in components}

    assert "dotnet" in techs
    assert "angular" in techs
    assert any(p.endswith("backend") or p == "backend" for p in paths)
    assert any(p.endswith("frontend") or p == "frontend" for p in paths)


def test_angular_uses_npm_lockfile():
    components = detect_components(FIXTURE)
    angular = next(c for c in components if c.technology == "angular")
    assert angular.metadata["package_manager"] == "npm"
    assert angular.metadata["resolved_versions_available"] is True
