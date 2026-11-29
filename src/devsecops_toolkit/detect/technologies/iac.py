from __future__ import annotations

from pathlib import Path

from devsecops_toolkit.models import Component, DetectionEvidence

# Formats commonly supported by Checkov that we advertise.
IAC_SUFFIXES = {
    ".tf",
    ".tf.json",
    ".yml",
    ".yaml",
    ".json",
    ".bicep",
    ".template",
}
IAC_NAMES = {
    "main.tf",
    "variables.tf",
    "outputs.tf",
    "chart.yaml",
    "values.yaml",
    "serverless.yml",
    "serverless.yaml",
    "template.json",
    "template.yml",
    "template.yaml",
    "cdk.json",
}


def detect_iac(root: Path, files: list[Path]) -> list[Component]:
    hits: list[Path] = []
    for f in files:
        name = f.name.lower()
        suffix = f.suffix.lower()
        if name in IAC_NAMES or suffix in {".tf", ".bicep"}:
            hits.append(f)
        elif name.endswith(".tf.json"):
            hits.append(f)
        elif "cloudformation" in str(f).lower() and suffix in {".yml", ".yaml", ".json"}:
            hits.append(f)
        elif "/helm/" in str(f).replace("\\", "/").lower() and name in {"chart.yaml", "values.yaml"}:
            hits.append(f)

    if not hits:
        return []

    # Group by nearest directory containing multiple IaC files
    by_dir: dict[Path, list[Path]] = {}
    for hit in hits:
        by_dir.setdefault(hit.parent.resolve(), []).append(hit)

    components: list[Component] = []
    for directory, group in by_dir.items():
        evidence = [
            DetectionEvidence(kind="file", path=_rel(root, g), detail="IaC marker") for g in group[:10]
        ]
        formats = sorted({_format_of(g) for g in group})
        components.append(
            Component(
                id=f"iac:{_rel(root, directory / group[0].name)}",
                name=directory.name,
                path=str(directory.relative_to(root)).replace("\\", "/") or ".",
                technology="iac",
                ecosystem="iac",
                evidence=evidence,
                metadata={"formats": formats, "file_count": len(group)},
            )
        )
    return components


def _format_of(path: Path) -> str:
    name = path.name.lower()
    if name.endswith(".tf") or name.endswith(".tf.json"):
        return "terraform"
    if name.endswith(".bicep"):
        return "bicep"
    if "chart.yaml" in name or "values.yaml" in name:
        return "helm"
    if "serverless" in name:
        return "serverless"
    if "template" in name:
        return "cloudformation"
    return "yaml"


def _rel(root: Path, path: Path) -> str:
    try:
        return str(path.relative_to(root)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")
