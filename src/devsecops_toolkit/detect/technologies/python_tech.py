from __future__ import annotations

from pathlib import Path

from devsecops_toolkit.models import Component, DetectionEvidence


def detect_python(root: Path, files: list[Path]) -> list[Component]:
    components: list[Component] = []
    seen_dirs: set[Path] = set()

    markers = []
    for f in files:
        name = f.name.lower()
        if name == "pyproject.toml" or name.startswith("requirements") and name.endswith(".txt"):
            markers.append(f)
        elif name in {"pipfile", "pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock"}:
            markers.append(f)

    for marker in markers:
        project_dir = marker.parent.resolve()
        if project_dir in seen_dirs:
            continue
        related = [m for m in markers if m.parent.resolve() == project_dir]
        if not related:
            continue
        seen_dirs.add(project_dir)

        evidence = [
            DetectionEvidence(kind="file", path=_rel(root, m), detail=m.name) for m in related
        ]
        lockfiles = [
            m
            for m in related
            if m.name.lower() in {"poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock"}
        ]
        req_files = [
            m for m in related if m.name.lower().startswith("requirements") and m.suffix == ".txt"
        ]
        has_pyproject = any(m.name == "pyproject.toml" for m in related)

        metadata = {
            "has_pyproject": has_pyproject,
            "requirements_files": [_rel(root, r) for r in req_files],
            "lockfiles": [_rel(root, lock) for lock in lockfiles],
            "resolved_versions_available": bool(lockfiles) or bool(req_files),
            "pip_audit_inputs": [
                _rel(root, path)
                for path in (
                    req_files + ([project_dir / "pyproject.toml"] if has_pyproject else [])
                )
            ],
        }
        relative_parts = project_dir.relative_to(root).parts
        if "infra" in {part.lower() for part in relative_parts}:
            metadata["scope"] = "auxiliary"
            metadata["scope_reason"] = "Python manifest is under infrastructure support files"
        if not metadata["resolved_versions_available"] and has_pyproject:
            metadata["audit_limitation"] = (
                "pyproject.toml found without a lockfile or requirements.txt; "
                "pip-audit may need an explicit requirements export."
            )

        components.append(
            Component(
                id=f"python:{_rel(root, project_dir / (related[0].name))}",
                name=project_dir.name,
                path=str(project_dir.relative_to(root)).replace("\\", "/") or ".",
                technology="python",
                ecosystem="pypi",
                evidence=evidence,
                metadata=metadata,
            )
        )
    return components


def _rel(root: Path, path: Path) -> str:
    try:
        return str(path.relative_to(root)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")
