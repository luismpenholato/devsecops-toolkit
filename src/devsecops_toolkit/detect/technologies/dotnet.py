from __future__ import annotations

import json
import re
from pathlib import Path

from devsecops_toolkit.models import Component, DetectionEvidence


def detect_dotnet(root: Path, files: list[Path]) -> list[Component]:
    components: list[Component] = []
    csproj_files = [f for f in files if f.suffix.lower() == ".csproj"]
    for csproj in csproj_files:
        rel = _rel(root, csproj)
        project_dir = csproj.parent
        evidence = [DetectionEvidence(kind="file", path=rel, detail="C# project file")]
        metadata: dict = {
            "project_file": rel,
            "has_packages_props": False,
            "has_packages_lock": False,
            "has_project_assets": False,
            "resolved_versions_available": False,
        }
        target_framework = _target_framework(csproj)
        metadata["target_framework"] = target_framework
        metadata["profile"] = "dotnet21" if target_framework == "netcoreapp2.1" else "dotnet-modern"

        packages_props = _find_up(project_dir, root, "Directory.Packages.props")
        if packages_props:
            metadata["has_packages_props"] = True
            evidence.append(
                DetectionEvidence(kind="file", path=_rel(root, packages_props), detail="central package management")
            )

        packages_lock = project_dir / "packages.lock.json"
        if packages_lock.is_file():
            metadata["has_packages_lock"] = True
            metadata["resolved_versions_available"] = True
            evidence.append(
                DetectionEvidence(kind="file", path=_rel(root, packages_lock), detail="NuGet lockfile")
            )

        assets = project_dir / "obj" / "project.assets.json"
        if assets.is_file():
            metadata["has_project_assets"] = True
            metadata["resolved_versions_available"] = True
            evidence.append(
                DetectionEvidence(
                    kind="file",
                    path=_rel(root, assets),
                    detail="restore output (project.assets.json)",
                )
            )
            try:
                data = json.loads(assets.read_text(encoding="utf-8"))
                metadata["assets_targets"] = list((data.get("targets") or {}).keys())[:5]
            except (OSError, json.JSONDecodeError):
                metadata["assets_parse_error"] = True

        if not metadata["resolved_versions_available"]:
            metadata["audit_limitation"] = (
                "No packages.lock.json or project.assets.json found; "
                "NuGet audit may be limited without a restore."
            )

        components.append(
            Component(
                id=f"dotnet:{rel}",
                name=csproj.stem,
                path=str(project_dir.relative_to(root)).replace("\\", "/") or ".",
                technology="dotnet",
                ecosystem="nuget",
                evidence=evidence,
                metadata=metadata,
            )
        )

    sln_files = [f for f in files if f.suffix.lower() == ".sln"]
    for sln in sln_files:
        rel = _rel(root, sln)
        components.append(
            Component(
                id=f"dotnet-sln:{rel}",
                name=sln.stem,
                path=str(sln.parent.relative_to(root)).replace("\\", "/") or ".",
                technology="dotnet-solution",
                ecosystem="nuget",
                evidence=[DetectionEvidence(kind="file", path=rel, detail="solution file")],
                metadata={"solution_file": rel},
            )
        )
    return components


def _find_up(start: Path, root: Path, filename: str) -> Path | None:
    current = start
    root = root.resolve()
    while True:
        candidate = current / filename
        if candidate.is_file():
            return candidate
        if current == root or current.parent == current:
            return None
        current = current.parent


def _target_framework(path: Path) -> str | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    match = re.search(r"<TargetFramework(?:s)?[^>]*>\s*([^<;]+)", text, re.IGNORECASE)
    return match.group(1).strip() if match else None


def _rel(root: Path, path: Path) -> str:
    return str(path.relative_to(root)).replace("\\", "/")
