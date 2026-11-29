from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from devsecops_toolkit.models import Category, Component, Policy, ScannerRun


@dataclass
class AdapterContext:
    root: Path
    output_dir: Path
    components: Sequence[Component]
    policy: Policy
    timeout_seconds: int
    image: str | None = None
    extra: dict = field(default_factory=dict)


class ScannerAdapter(ABC):
    name: str
    category: Category
    executable: str

    @abstractmethod
    def is_applicable(self, ctx: AdapterContext) -> bool:
        raise NotImplementedError

    @abstractmethod
    def run(self, ctx: AdapterContext) -> ScannerRun:
        raise NotImplementedError

    def doctor(self) -> dict:
        from devsecops_toolkit.process import run_command, which

        path = which(self.executable)
        version = None
        if path:
            result = run_command([self.executable, "--version"], timeout=20)
            if result.returncode != 0:
                result = run_command([self.executable, "version"], timeout=20)
            blob = (result.stdout or result.stderr).strip()
            version = blob.splitlines()[0] if blob else None
        return {
            "scanner": self.name,
            "executable": self.executable,
            "available": path is not None,
            "path": path,
            "version": version,
            "category": self.category.value,
        }
