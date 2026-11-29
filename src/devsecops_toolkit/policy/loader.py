from __future__ import annotations

from importlib import resources
from pathlib import Path

import yaml

from devsecops_toolkit.models import ExceptionRule, Policy, Severity


def load_policy(path: str | Path | None = None) -> Policy:
    if path is None:
        text = resources.files("devsecops_toolkit.policy").joinpath("default_policy.yml").read_text(
            encoding="utf-8"
        )
        source = "builtin:default_policy.yml"
        data = yaml.safe_load(text) or {}
    else:
        policy_path = Path(path).resolve()
        if not policy_path.is_file():
            raise FileNotFoundError(f"policy file not found: {policy_path}")
        data = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
        source = str(policy_path)

    mode = str(data.get("mode", "report")).lower()
    if mode not in {"report", "enforce"}:
        raise ValueError(f"invalid policy mode: {mode}")

    exceptions: list[ExceptionRule] = []
    for item in data.get("exceptions") or []:
        justification = str(item.get("justification") or "").strip()
        if not justification:
            raise ValueError("each exception requires a non-empty justification")
        exceptions.append(
            ExceptionRule(
                rule_id=item.get("rule_id"),
                finding_id=item.get("finding_id"),
                tool=item.get("tool"),
                path=item.get("path"),
                package=item.get("package"),
                justification=justification,
                expires_on=item.get("expires_on"),
            )
        )

    return Policy(
        version=int(data.get("version", 1)),
        mode=mode,
        categories=[str(c).lower() for c in (data.get("categories") or [])],
        block_severity=Severity.from_str(str(data.get("block_severity", "high"))),
        required_scanners=[str(s) for s in (data.get("required_scanners") or [])],
        exceptions=exceptions,
        scanner_timeout_seconds=int(data.get("scanner_timeout_seconds", 300)),
        allow_incomplete_required=bool(data.get("allow_incomplete_required", False)),
        source_path=source,
    )
