from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass


@dataclass
class CommandResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    executable_found: bool = True


def which(executable: str) -> str | None:
    return shutil.which(executable)


def run_command(
    argv: Sequence[str],
    *,
    cwd: str | None = None,
    timeout: int | None = 300,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
) -> CommandResult:
    """Run a process with an argv list (never a shell string)."""
    if not argv:
        raise ValueError("argv must not be empty")

    executable = argv[0]
    resolved = which(executable) if not _looks_like_path(executable) else executable
    if resolved is None and not _looks_like_path(executable):
        return CommandResult(
            argv=list(argv),
            returncode=127,
            stdout="",
            stderr=f"executable not found: {executable}",
            timed_out=False,
            executable_found=False,
        )

    cmd = list(argv)
    if resolved and not _looks_like_path(executable):
        cmd[0] = resolved

    try:
        completed = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            input=input_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            shell=False,
            check=False,
        )
        return CommandResult(
            argv=cmd,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
            timed_out=False,
            executable_found=True,
        )
    except FileNotFoundError:
        return CommandResult(
            argv=cmd,
            returncode=127,
            stdout="",
            stderr=f"executable not found: {cmd[0]}",
            timed_out=False,
            executable_found=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return CommandResult(
            argv=cmd,
            returncode=124,
            stdout=stdout,
            stderr=stderr or f"timed out after {timeout}s",
            timed_out=True,
            executable_found=True,
        )


def _looks_like_path(value: str) -> bool:
    return "/" in value or "\\" in value or value.endswith(".exe")
