from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from devsecops_toolkit.integrations.defectdojo.client import DefectDojoClient, DefectDojoError
from devsecops_toolkit.integrations.defectdojo.export import export_generic_findings

_COMPLETED = {"completed_clean", "completed_with_findings"}


@dataclass
class SyncResult:
    ok: bool
    action: str
    product_id: int | None = None
    engagement_id: int | None = None
    test_id: int | None = None
    finding_count: int | None = None
    test_url: str | None = None
    message: str = ""
    error_kind: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_dojo_config(path: Path) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("DefectDojo config must be a mapping")
    return data


def sync_report(
    *,
    report_path: Path,
    config_path: Path,
    token: str | None = None,
    export_path: Path | None = None,
) -> SyncResult:
    """Import or reimport a toolkit report into DefectDojo.

    close_old_findings defaults to false. Auto-close is only allowed when the
    config explicitly enables it AND the report has complete comparable coverage.
    """
    config = load_dojo_config(config_path)
    base_url = str(config.get("base_url") or "").rstrip("/")
    if not base_url:
        return SyncResult(ok=False, action="none", message="base_url missing", error_kind="config_error")

    api_token = token or os.environ.get(str(config.get("token_env") or "DEFECTDOJO_API_TOKEN"))
    if not api_token:
        return SyncResult(
            ok=False,
            action="none",
            message="API token missing (set DEFECTDOJO_API_TOKEN or config token_env)",
            error_kind="auth_error",
        )

    try:
        product_id = _require_int(config, "product_id")
        engagement_id = _require_int(config, "engagement_id")
        test_id = _require_int(config, "test_id")
    except (TypeError, ValueError):
        return SyncResult(False, "none", message="Dojo IDs must be positive integers", error_kind="config_error")
    if product_id is None or engagement_id is None:
        return SyncResult(
            ok=False,
            action="none",
            message="product_id and engagement_id are required",
            error_kind="config_error",
        )

    report = json.loads(report_path.read_text(encoding="utf-8"))
    out = export_path or report_path.with_name("dojo-generic.json")
    export_generic_findings(report, output=out)

    target = report.get("target") or {}
    for config_key, field in (("project_id", "projectId"), ("branch", "branch")):
        if config_key in config and config[config_key] != target.get(field):
            return SyncResult(False, "none", message=f"Unexpected report scope: {field}", error_kind="config_error")
    close_old = config.get("close_old_findings", False)
    if not isinstance(close_old, bool):
        return SyncResult(False, "none", message="Use a YAML boolean for close_old_findings", error_kind="config_error")
    if close_old and not _complete_coverage(report):
        return SyncResult(
            ok=False,
            action="none",
            product_id=product_id,
            engagement_id=engagement_id,
            message="close_old_findings refused: report coverage is incomplete",
            error_kind="config_error",
        )

    if close_old:
        baseline_file = config.get("previous_report")
        if not (config.get("test_id") and config.get("project_id") and config.get("branch") and baseline_file):
            return SyncResult(False, "none", message="Auto-close requires a scoped Test and its previous_report",
                              error_kind="config_error")
        baseline = json.loads((config_path.parent / baseline_file).read_text(encoding="utf-8"))
        if not _complete_coverage(baseline) or _scope(baseline) != _scope(report):
            return SyncResult(False, "none", message="Prior scan scope or policy differs", error_kind="config_error")

    scan_type = str(config.get("scan_type") or "Generic Findings Import")
    if test_id and not (config.get("project_id") and config.get("branch")):
        return SyncResult(False, "none", message="A pinned Test requires project_id and branch",
                          error_kind="config_error")
    client = DefectDojoClient(base_url, api_token, timeout=int(config.get("timeout_seconds") or 60))
    target = report.get("target") or {}

    fields: dict[str, Any] = {
        "scan_type": scan_type,
        "active": "true",
        "verified": "false",
        "close_old_findings": "true" if close_old else "false",
        "skip_duplicates": "true",
        "scan_date": (report.get("generatedAt") or "")[:10] or None,
        "service": target.get("projectId") or target.get("pathDisplay"),
        "tags": ",".join(
            t
            for t in [
                f"project:{target.get('projectId')}" if target.get("projectId") else "",
                f"branch:{target.get('branch')}" if target.get("branch") else "",
            ]
            if t
        )
        or None,
    }

    try:
        if test_id:
            fields["test"] = int(test_id)
            fields["engagement"] = engagement_id
            response = client.reimport_scan(file_path=out, fields=fields)
            action = "reimport"
            resolved_test = int(response.get("test") or test_id)
        else:
            fields["product"] = product_id  # some versions accept product name/id via engagement
            fields["engagement"] = engagement_id
            response = client.import_scan(file_path=out, fields=fields)
            action = "import"
            resolved_test = int(response.get("test") or 0) or None

        count = None
        if not resolved_test:
            return SyncResult(False, action, message="No Test ID in response. Check Dojo before retrying.",
                              error_kind="unconfirmed")
        try:
            count = client.count_findings(resolved_test)
        except DefectDojoError as exc:
            return SyncResult(False, action, product_id, engagement_id, resolved_test,
                              test_url=f"{base_url}/test/{resolved_test}",
                              message=f"Scan accepted; count unavailable: {exc}. Do not repeat the import.",
                              error_kind=exc.kind)
        test_url = f"{base_url}/test/{resolved_test}" if resolved_test else None
        return SyncResult(
            ok=True,
            action=action,
            product_id=product_id,
            engagement_id=engagement_id,
            test_id=resolved_test,
            finding_count=count,
            test_url=test_url,
            message=f"{action} succeeded",
        )
    except DefectDojoError as exc:
        return SyncResult(
            ok=False,
            action="import" if not test_id else "reimport",
            product_id=product_id,
            engagement_id=engagement_id,
            test_id=int(test_id) if test_id else None,
            message=str(exc),
            error_kind=exc.kind,
        )


def _scope(report: dict) -> tuple:
    target = report.get("target") or {}
    policy = {k: v for k, v in (report.get("policy") or {}).items() if k != "source_path"}
    runs = report.get("runs") or report.get("coverage") or []
    return (target.get("projectId"), target.get("repository"), target.get("branch"), policy,
            sorted((r["scanner"], r.get("version") or "") for r in runs if r.get("status") != "not_applicable"))


def _require_int(config: dict[str, Any], key: str) -> int | None:
    value = config.get(key)
    if value is None or value == "":
        return None
    if isinstance(value, bool) or not str(value).isdigit() or int(value) < 1:
        raise ValueError(key)
    return int(value)


def _complete_coverage(report: dict[str, Any]) -> bool:
    stats = report.get("coverageStats") or {}
    applicable = int(stats.get("applicable") or 0)
    completed = int(stats.get("completed") or 0)
    if applicable == 0:
        return False
    if completed != applicable:
        return False
    # Double-check run statuses when present
    runs = report.get("runs") or report.get("coverage") or []
    if not runs or sum(r.get("status") in _COMPLETED for r in runs) != completed:
        return False
    for run in runs:
        status = run.get("status")
        if status and status not in _COMPLETED and status != "not_applicable":
            return False
    return True
