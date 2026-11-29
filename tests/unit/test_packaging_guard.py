"""Guard against packaging holes that editable/PYTHONPATH installs hide."""

from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# These modules are imported by the CLI entrypoint; if gitignored, hatchling
# omits them from the wheel and `pip install dist/*.whl` breaks.
_REQUIRED_SOURCE_FILES = [
    "src/devsecops_toolkit/reports/__init__.py",
    "src/devsecops_toolkit/reports/builder.py",
    "src/devsecops_toolkit/reports/redaction.py",
    "src/devsecops_toolkit/reports/dashboard.py",
    "src/devsecops_toolkit/reports/templates/dashboard.html",
    "src/devsecops_toolkit/policy/default_policy.yml",
    "src/devsecops_toolkit/integrations/defectdojo/export.py",
]


def test_required_package_sources_exist_on_disk():
    for rel in _REQUIRED_SOURCE_FILES:
        assert (ROOT / rel).is_file(), f"missing required package file: {rel}"


def test_required_package_sources_are_not_gitignored():
    for rel in _REQUIRED_SOURCE_FILES:
        completed = subprocess.run(
            ["git", "check-ignore", "-q", rel],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        assert completed.returncode == 1, (
            f"{rel} is gitignored (exit {completed.returncode}); "
            "hatchling will omit it from the wheel"
        )
