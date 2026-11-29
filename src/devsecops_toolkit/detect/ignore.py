from __future__ import annotations

from pathlib import Path

IGNORE_DIR_NAMES = {
    ".git",
    "node_modules",
    "bin",
    "obj",
    "dist",
    "coverage",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".idea",
    ".vs",
    "vendor",
}


def should_skip_dir(path: Path) -> bool:
    name = path.name.lower()
    if name in IGNORE_DIR_NAMES:
        return True
    if name.startswith(".") and name not in {".github", ".gitlab"}:
        # Skip hidden dirs except common CI folders that may contain IaC.
        if name in {".github", ".gitlab", ".azuredevops"}:
            return False
        return True
    return False


def iter_files(root: Path):
    root = root.resolve()
    for current, _dirnames, filenames in _walk(root):
        for filename in filenames:
            yield Path(current) / filename


def _walk(root: Path):
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = list(current.iterdir())
        except (PermissionError, OSError):
            continue
        dirnames: list[str] = []
        filenames: list[str] = []
        for entry in entries:
            if entry.is_dir():
                if should_skip_dir(entry):
                    continue
                dirnames.append(entry.name)
                stack.append(entry)
            elif entry.is_file():
                filenames.append(entry.name)
        yield current, dirnames, filenames
