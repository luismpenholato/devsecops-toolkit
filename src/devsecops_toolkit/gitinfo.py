from __future__ import annotations

from pathlib import Path

from devsecops_toolkit.process import run_command


def detect_commit(path: Path) -> str | None:
    result = run_command(
        ["git", "rev-parse", "HEAD"],
        cwd=str(path),
        timeout=15,
    )
    if result.returncode != 0 or not result.stdout.strip():
        return None
    return result.stdout.strip()


def detect_branch(path: Path) -> str | None:
    result = run_command(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=str(path),
        timeout=15,
    )
    if result.returncode != 0:
        return None
    branch = result.stdout.strip()
    if not branch or branch == "HEAD":
        return None
    return branch


def is_shallow_clone(path: Path) -> bool | None:
    result = run_command(
        ["git", "rev-parse", "--is-shallow-repository"],
        cwd=str(path),
        timeout=15,
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip().lower() == "true"
