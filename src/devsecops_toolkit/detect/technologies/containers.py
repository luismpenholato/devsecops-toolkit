from __future__ import annotations

from pathlib import Path

from devsecops_toolkit.models import Component, DetectionEvidence


def detect_containers(root: Path, files: list[Path]) -> list[Component]:
    components: list[Component] = []
    for f in files:
        name = f.name.lower()
        if name == "dockerfile" or name.startswith("dockerfile."):
            rel = _rel(root, f)
            components.append(
                Component(
                    id=f"dockerfile:{rel}",
                    name=f.name,
                    path=str(f.parent.relative_to(root)).replace("\\", "/") or ".",
                    technology="dockerfile",
                    ecosystem="container",
                    evidence=[DetectionEvidence(kind="file", path=rel, detail="Dockerfile")],
                    metadata={"dockerfile": rel},
                )
            )
        elif name in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
            rel = _rel(root, f)
            components.append(
                Component(
                    id=f"compose:{rel}",
                    name=f.name,
                    path=str(f.parent.relative_to(root)).replace("\\", "/") or ".",
                    technology="docker-compose",
                    ecosystem="container",
                    evidence=[DetectionEvidence(kind="file", path=rel, detail="Compose file")],
                    metadata={"compose_file": rel},
                )
            )
    return components


def _rel(root: Path, path: Path) -> str:
    return str(path.relative_to(root)).replace("\\", "/")
