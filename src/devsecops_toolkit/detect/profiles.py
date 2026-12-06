from __future__ import annotations

from collections.abc import Iterable

from devsecops_toolkit.models import Component


def component_profile(component: Component) -> str:
    """Return a stable execution profile for a detected component."""
    metadata = component.metadata
    if metadata.get("scope") == "auxiliary":
        return "auxiliary"
    if component.technology == "angular":
        major = _major(metadata.get("framework_version"))
        return "angular7" if major == 7 else "angular14" if major == 14 else "angular-modern"
    if component.technology == "dotnet":
        target = str(metadata.get("target_framework") or "").lower()
        return "dotnet21" if target in {"netcoreapp2.1", "netstandard2.1"} else "dotnet-modern"
    if component.technology == "powerbi-dax":
        return "powerbi-dax"
    return component.technology


def selected_scanners(components: Iterable[Component]) -> dict[str, list[str]]:
    """Explain which scanners are expected for each detected profile.

    Adapters still make the final applicability decision. This map is deliberately
    explanatory and is persisted in reports so a missing scanner is actionable.
    """
    result: dict[str, list[str]] = {}
    for component in components:
        profile = component_profile(component)
        selected = result.setdefault(profile, [])
        for scanner in _scanners_for_component(profile, component):
            if scanner not in selected:
                selected.append(scanner)
    return result


def _scanners_for_profile(profile: str) -> list[str]:
    common = ["semgrep", "gitleaks"]
    if profile.startswith("angular") or profile in {"react", "vue", "node"}:
        return [*common, "trivy-fs"]
    if profile.startswith("dotnet"):
        return [*common, "nuget-audit", "trivy-fs"]
    if profile == "python":
        return [*common, "bandit", "trivy-fs"]
    if profile == "powerbi-dax":
        return ["gitleaks", "dax-safety"]
    return common


def _scanners_for_component(profile: str, component: Component) -> list[str]:
    scanners = _scanners_for_profile(profile)
    if profile.startswith("angular") or profile in {"react", "vue", "node"}:
        if component.metadata.get("package_manager") == "npm":
            scanners.append("npm-audit")
    if profile == "python" and component.metadata.get("requirements_files"):
        scanners.append("pip-audit")
    return scanners


def _major(value: object) -> int | None:
    try:
        return int(str(value or "").lstrip("^~>= ").split(".", 1)[0])
    except ValueError:
        return None
