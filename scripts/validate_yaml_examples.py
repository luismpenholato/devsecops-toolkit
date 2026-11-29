"""Structural YAML parse for examples/templates (local validation only)."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
FILES = [
    ROOT / "azure-pipelines/templates/scan-repositories.yml",
    ROOT / "examples/azure-devops/azure-pipelines.yml",
    ROOT / "examples/github-actions/consumer-scan.yml",
    ROOT / "examples/policies/report.yml",
    ROOT / "examples/policies/enforce.yml",
    ROOT / "examples/defectdojo/dojo.example.yml",
    ROOT / ".github/workflows/ci.yml",
]


def _azure_checkout_guard(path: Path, text: str) -> list[str]:
    errors: list[str] = []
    if path.name != "scan-repositories.yml":
        return errors
    has_none = bool(re.search(r"(?m)^\s*-\s*checkout:\s*none\s*$", text))
    has_other = bool(re.search(r"(?m)^\s*-\s*checkout:\s*(?!none\b)\S+", text))
    if has_none and has_other:
        errors.append(
            f"{path.relative_to(ROOT)}: invalid Azure combination — "
            "`checkout: none` must not appear with other checkout steps"
        )
    if has_none:
        errors.append(
            f"{path.relative_to(ROOT)}: `checkout: none` is not allowed in this template"
        )
    return errors


def main() -> int:
    failed = False
    for path in FILES:
        text = path.read_text(encoding="utf-8")
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            print(f"FAIL {path.relative_to(ROOT)}: {exc}")
            failed = True
            continue
        print(f"OK   {path.relative_to(ROOT)} -> {type(data).__name__}")
        for err in _azure_checkout_guard(path, text):
            print(f"FAIL {err}")
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
