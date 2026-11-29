from __future__ import annotations

import json
from pathlib import Path

from devsecops_toolkit.models import Component, DetectionEvidence


def detect_javascript(root: Path, files: list[Path]) -> list[Component]:
    package_files = [f for f in files if f.name == "package.json"]
    if not package_files:
        return []

    # Prefer workspace roots that own a shared lockfile; avoid duplicate audits.
    lock_owners = _lockfile_owners(root, files)
    components: list[Component] = []

    for package_json in package_files:
        rel = _rel(root, package_json)
        project_dir = package_json.parent
        try:
            data = json.loads(package_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}

        deps = {
            **(data.get("dependencies") or {}),
            **(data.get("devDependencies") or {}),
            **(data.get("peerDependencies") or {}),
        }
        framework = _classify_framework(deps, data)
        package_manager, lockfile = _detect_package_manager(project_dir, root, lock_owners)

        evidence = [DetectionEvidence(kind="file", path=rel, detail="package.json")]
        if lockfile:
            evidence.append(
                DetectionEvidence(kind="file", path=_rel(root, lockfile), detail=f"{package_manager} lockfile")
            )

        workspaces = data.get("workspaces")
        is_workspace_root = bool(workspaces)
        metadata = {
            "framework": framework,
            "package_manager": package_manager,
            "lockfile": _rel(root, lockfile) if lockfile else None,
            "is_workspace_root": is_workspace_root,
            "resolved_versions_available": lockfile is not None,
            "package_name": data.get("name") or project_dir.name,
        }
        if not lockfile:
            metadata["audit_limitation"] = (
                f"No lockfile found for {package_manager or 'npm'}; "
                "dependency audit may be skipped or incomplete."
            )

        # Deduplicate: if this package.json shares a lockfile already claimed by a parent
        # workspace audit unit, mark as nested package (still detected, not double-audited).
        audit_unit = _audit_unit_key(project_dir, root, lockfile)
        metadata["audit_unit"] = audit_unit
        metadata["skip_duplicate_audit"] = False

        components.append(
            Component(
                id=f"js:{rel}",
                name=str(data.get("name") or project_dir.name),
                path=str(project_dir.relative_to(root)).replace("\\", "/") or ".",
                technology=framework,
                ecosystem="javascript",
                evidence=evidence,
                metadata=metadata,
            )
        )

    _mark_duplicate_audits(components)
    return components


def _mark_duplicate_audits(components: list[Component]) -> None:
    seen: dict[str, str] = {}
    for component in sorted(components, key=lambda c: c.path.count("/")):
        unit = str(component.metadata.get("audit_unit") or component.path)
        if unit in seen:
            component.metadata["skip_duplicate_audit"] = True
            component.metadata["audit_shared_with"] = seen[unit]
        else:
            seen[unit] = component.id


def _audit_unit_key(project_dir: Path, root: Path, lockfile: Path | None) -> str:
    if lockfile:
        return str(lockfile.resolve())
    return str(project_dir.resolve())


def _lockfile_owners(root: Path, files: list[Path]) -> dict[Path, Path]:
    owners: dict[Path, Path] = {}
    for f in files:
        if f.name in {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "npm-shrinkwrap.json"}:
            owners[f.parent.resolve()] = f
    return owners


def _detect_package_manager(
    project_dir: Path, root: Path, lock_owners: dict[Path, Path]
) -> tuple[str, Path | None]:
    current = project_dir.resolve()
    root = root.resolve()
    while True:
        if current in lock_owners:
            lock = lock_owners[current]
            name = lock.name
            if name == "package-lock.json" or name == "npm-shrinkwrap.json":
                return "npm", lock
            if name == "pnpm-lock.yaml":
                return "pnpm", lock
            if name == "yarn.lock":
                return "yarn", lock
            if name == "bun.lockb":
                return "bun", lock
        if current == root or current.parent == current:
            break
        current = current.parent

    # Fallback: local files without walking owners map
    for name, manager in (
        ("package-lock.json", "npm"),
        ("npm-shrinkwrap.json", "npm"),
        ("pnpm-lock.yaml", "pnpm"),
        ("yarn.lock", "yarn"),
        ("bun.lockb", "bun"),
    ):
        candidate = project_dir / name
        if candidate.is_file():
            return manager, candidate
    return "npm", None


def _classify_framework(deps: dict, data: dict) -> str:
    names = {k.lower() for k in deps}
    if "@angular/core" in names or any(k.startswith("@angular/") for k in names):
        return "angular"
    if "react" in names or "react-dom" in names or "next" in names:
        return "react"
    if "vue" in names or "nuxt" in names:
        return "vue"
    scripts = data.get("scripts") or {}
    if any("ng " in str(v) or "ng.cmd" in str(v) for v in scripts.values()):
        return "angular"
    return "node"


def _rel(root: Path, path: Path) -> str:
    return str(path.relative_to(root)).replace("\\", "/")
