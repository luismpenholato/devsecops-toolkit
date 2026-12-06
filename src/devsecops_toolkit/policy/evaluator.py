from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime

from devsecops_toolkit.models import (
    SEVERITY_RANK,
    Finding,
    Policy,
    RunStatus,
    ScannerRun,
)


@dataclass
class PolicyDecision:
    exit_code: int
    mode: str
    blocked: bool
    reasons: list[str]
    active_findings: list[Finding]
    suppressed_findings: list[Finding]


def evaluate_policy(
    policy: Policy,
    runs: Iterable[ScannerRun],
    expected_scanners: Iterable[str] | None = None,
) -> PolicyDecision:
    runs_list = list(runs)
    active: list[Finding] = []
    suppressed: list[Finding] = []
    reasons: list[str] = []

    for run in runs_list:
        for finding in run.findings:
            if _is_suppressed(finding, policy):
                finding.suppressed = True
                finding.suppression_reason = "matched active policy exception"
                suppressed.append(finding)
            else:
                finding.suppressed = False
                active.append(finding)

    operational_error = any(r.status == RunStatus.ERROR for r in runs_list)
    required_scanners = list(policy.required_scanners)
    if policy.mode == "enforce" and not required_scanners and expected_scanners:
        required_scanners = sorted(set(expected_scanners))

    incomplete_required: list[str] = []
    for required in required_scanners:
        matching = [r for r in runs_list if r.scanner == required]
        if not matching:
            incomplete_required.append(required)
            continue
        status = matching[-1].status
        if status in {
            RunStatus.ERROR,
            RunStatus.PREREQUISITE_MISSING,
            RunStatus.SKIPPED_BY_CONFIG,
        }:
            incomplete_required.append(required)

    blocking_findings = [
        f
        for f in active
        if SEVERITY_RANK.get(f.severity, 0) >= SEVERITY_RANK.get(policy.block_severity, 3)
    ]

    if operational_error:
        reasons.append("one or more scanners failed with an execution error")
        return PolicyDecision(
            exit_code=2,
            mode=policy.mode,
            blocked=True,
            reasons=reasons,
            active_findings=active,
            suppressed_findings=suppressed,
        )

    if incomplete_required and not policy.allow_incomplete_required:
        reasons.append(
            "required scanner(s) incomplete: " + ", ".join(sorted(set(incomplete_required)))
        )
        if policy.mode == "enforce":
            return PolicyDecision(
                exit_code=1,
                mode=policy.mode,
                blocked=True,
                reasons=reasons,
                active_findings=active,
                suppressed_findings=suppressed,
            )

    if policy.mode == "enforce" and blocking_findings:
        reasons.append(
            f"{len(blocking_findings)} finding(s) at or above {policy.block_severity.value}"
        )
        return PolicyDecision(
            exit_code=1,
            mode=policy.mode,
            blocked=True,
            reasons=reasons,
            active_findings=active,
            suppressed_findings=suppressed,
        )

    if incomplete_required and policy.mode == "report":
        reasons.append(
            "required scanner(s) incomplete (report mode): "
            + ", ".join(sorted(set(incomplete_required)))
        )

    return PolicyDecision(
        exit_code=0,
        mode=policy.mode,
        blocked=False,
        reasons=reasons or ["execution completed according to policy"],
        active_findings=active,
        suppressed_findings=suppressed,
    )


def _is_suppressed(finding: Finding, policy: Policy) -> bool:
    """Return True only when every filter present on the exception matches the finding.

    If the exception specifies ``package`` or ``path``, the finding must also have that
    field populated and matching. A missing field on the finding is never a match.
    """
    today = date.today()
    for exc in policy.exceptions:
        if exc.expires_on:
            try:
                expires = datetime.strptime(exc.expires_on, "%Y-%m-%d").date()
            except ValueError:
                continue
            if expires < today:
                continue

        filters: list[bool] = []

        if exc.tool:
            filters.append(bool(finding.tool) and exc.tool.lower() == finding.tool.lower())
        if exc.rule_id:
            filters.append(finding.rule_id == exc.rule_id)
        if exc.finding_id:
            filters.append((finding.fingerprint or "") == exc.finding_id)
        if exc.path:
            if not finding.path:
                filters.append(False)
            else:
                filters.append(_normalize_path(exc.path) in _normalize_path(finding.path))
        if exc.package:
            if not finding.package:
                filters.append(False)
            else:
                filters.append(exc.package.lower() == finding.package.lower())

        if filters and all(filters):
            return True
    return False


def _normalize_path(value: str) -> str:
    return value.replace("\\", "/").lower()
