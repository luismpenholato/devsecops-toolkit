from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from devsecops_toolkit.adapters.base import AdapterContext
from devsecops_toolkit.adapters.registry import all_adapters
from devsecops_toolkit.models import Category, Component, Policy, RunStatus, ScannerRun


def run_scan(
    *,
    root: Path,
    output_dir: Path,
    components: Sequence[Component],
    policy: Policy,
    image: str | None = None,
    extra: dict | None = None,
    image_only: bool = False,
) -> list[ScannerRun]:
    ctx = AdapterContext(
        root=root,
        output_dir=output_dir,
        components=components,
        policy=policy,
        timeout_seconds=policy.scanner_timeout_seconds,
        image=image,
        extra=extra or {},
    )

    enabled_categories = {c.lower() for c in policy.categories} if policy.categories else None
    runs: list[ScannerRun] = []

    for adapter in all_adapters():
        if image_only and adapter.category != Category.IMAGE:
            continue
        if not image_only and adapter.category == Category.IMAGE and not image:
            continue
        if enabled_categories is not None and adapter.category.value not in enabled_categories:
            runs.append(
                ScannerRun(
                    scanner=adapter.name,
                    category=adapter.category,
                    status=RunStatus.SKIPPED_BY_CONFIG,
                    message=f"category '{adapter.category.value}' disabled by policy",
                )
            )
            continue
        if not adapter.is_applicable(ctx):
            runs.append(
                ScannerRun(
                    scanner=adapter.name,
                    category=adapter.category,
                    status=RunStatus.NOT_APPLICABLE,
                    message="no matching components for this scanner",
                )
            )
            continue
        try:
            runs.append(adapter.run(ctx))
        except Exception as exc:  # noqa: BLE001 — preserve partial results
            runs.append(
                ScannerRun(
                    scanner=adapter.name,
                    category=adapter.category,
                    status=RunStatus.ERROR,
                    message=f"adapter crashed: {type(exc).__name__}: {exc}",
                )
            )
    return runs
