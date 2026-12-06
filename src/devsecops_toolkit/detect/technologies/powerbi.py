from __future__ import annotations

from pathlib import Path

from devsecops_toolkit.models import Component, DetectionEvidence


def detect_powerbi(root: Path, files: list[Path]) -> list[Component]:
    dax_files = [f for f in files if f.suffix.lower() in {".dax", ".daxquery"}]
    if not dax_files:
        return []
    return [
        Component(
            id="powerbi-dax:" + str(root),
            name="Power BI DAX",
            path=".",
            technology="powerbi-dax",
            ecosystem="powerbi",
            evidence=[
                DetectionEvidence(
                    kind="file",
                    path=str(f.relative_to(root)).replace("\\", "/"),
                    detail="DAX file",
                )
                for f in dax_files[:20]
            ],
            metadata={"profile": "powerbi-dax", "dax_files": len(dax_files)},
        )
    ]
