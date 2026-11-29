#!/usr/bin/env python3
"""Generate a local offline demo: synthetic reports, aggregate dashboard, DefectDojo export.

Optional live DefectDojo sync when DEFECTDOJO_API_TOKEN and a running instance exist.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from devsecops_toolkit.integrations.defectdojo.export import export_generic_findings  # noqa: E402
from devsecops_toolkit.integrations.defectdojo.sync import sync_report  # noqa: E402
from devsecops_toolkit.models import (  # noqa: E402
    Category,
    Finding,
    Policy,
    RunStatus,
    ScannerRun,
    Severity,
)
from devsecops_toolkit.policy.evaluator import PolicyDecision  # noqa: E402
from devsecops_toolkit.reports import load_reports, write_dashboard, write_reports  # noqa: E402


def _policy() -> Policy:
    return Policy(
        version=1,
        mode="report",
        categories=["code", "dependencies", "secrets", "runtime"],
        block_severity=Severity.HIGH,
        required_scanners=[],
    )


def _write_run(
    *,
    output: Path,
    project_id: str,
    branch: str,
    commit: str,
    findings: list[Finding],
    runs: list[ScannerRun],
    exit_code: int = 0,
) -> Path:
    decision = PolicyDecision(
        exit_code=exit_code,
        mode="report",
        blocked=exit_code != 0,
        reasons=["demo execution"],
        active_findings=findings,
        suppressed_findings=[],
    )
    write_reports(
        output_dir=output,
        root=Path(f"/demo/{project_id}"),
        components=[],
        runs=runs,
        policy=_policy(),
        decision=decision,
        commit=commit,
        project_id=project_id,
        branch=branch,
        repository=project_id,
    )
    return output / "report.json"


def main() -> int:
    parser = argparse.ArgumentParser(description="Local DevSecOps Toolkit demo")
    parser.add_argument(
        "--output",
        default=str(ROOT / "demo-output"),
        help="Directory for generated history/dashboard/export",
    )
    parser.add_argument(
        "--dojo-config",
        default="",
        help="Optional DefectDojo config for live import/reimport",
    )
    args = parser.parse_args()
    out = Path(args.output).resolve()
    history = out / "history"
    panel = out / "panel"
    history.mkdir(parents=True, exist_ok=True)

    known = Finding(
        tool="zap-import",
        category="runtime",
        severity=Severity.MEDIUM,
        rule_id="10020",
        title="Missing Anti-clickjacking Header",
        path="https://orders-api.example.local/login",
        message="Missing frame protection header",
        remediation="Set X-Frame-Options or CSP frame-ancestors.",
        fingerprint="zap|10020|login",
    )
    nuget = Finding(
        tool="nuget-audit",
        category="dependencies",
        severity=Severity.HIGH,
        rule_id="https://github.com/advisories/GHSA-demo",
        title="Newtonsoft.Json@12.0.1",
        package="Newtonsoft.Json",
        installed_version="12.0.1",
        component="dotnet:backend",
        path="backend",
        message="direct dependency",
        remediation="Review advisory and upgrade Newtonsoft.Json",
        fingerprint="nuget|Newtonsoft.Json|12.0.1|GHSA-demo|backend",
        extra={"direct": True},
    )

    # orders-api run 1 (complete-ish with known finding)
    _write_run(
        output=history / "orders-api" / "run-1",
        project_id="orders-api",
        branch="main",
        commit="aaa111",
        findings=[known, nuget],
        runs=[
            ScannerRun(
                scanner="zap-import",
                category=Category.RUNTIME,
                status=RunStatus.COMPLETED_WITH_FINDINGS,
                findings=[known],
            ),
            ScannerRun(
                scanner="nuget-audit",
                category=Category.DEPENDENCIES,
                status=RunStatus.COMPLETED_WITH_FINDINGS,
                findings=[nuget],
            ),
        ],
    )
    # orders-api run 2 (same finding + incomplete scanner)
    _write_run(
        output=history / "orders-api" / "run-2",
        project_id="orders-api",
        branch="main",
        commit="bbb222",
        findings=[known],
        exit_code=2,
        runs=[
            ScannerRun(
                scanner="zap-import",
                category=Category.RUNTIME,
                status=RunStatus.COMPLETED_WITH_FINDINGS,
                findings=[known],
            ),
            ScannerRun(
                scanner="semgrep",
                category=Category.CODE,
                status=RunStatus.ERROR,
                message="timed out",
            ),
        ],
    )
    # orders-web single run
    web_finding = Finding(
        tool="npm-audit",
        category="dependencies",
        severity=Severity.HIGH,
        rule_id="GHSA-left-pad",
        title="left-pad@1.0.0",
        package="left-pad",
        installed_version="1.0.0",
        fixed_version="1.0.1",
        component="js:frontend",
        path="frontend",
        message="direct dependency",
        remediation="Upgrade left-pad to 1.0.1",
        fingerprint="npm|left-pad|1.0.0|GHSA-left-pad|frontend",
        extra={"direct": True},
    )
    _write_run(
        output=history / "orders-web" / "run-1",
        project_id="orders-web",
        branch="main",
        commit="ccc333",
        findings=[web_finding],
        runs=[
            ScannerRun(
                scanner="npm-audit",
                category=Category.DEPENDENCIES,
                status=RunStatus.COMPLETED_WITH_FINDINGS,
                findings=[web_finding],
            )
        ],
    )

    reports = load_reports(history)
    dash = write_dashboard(reports=reports, output_dir=panel)
    api_report = history / "orders-api" / "run-2" / "report.json"
    dojo_path = out / "dojo-generic.json"
    export_generic_findings(api_report, output=dojo_path)

    print("Demo artifacts generated")
    print(f"  History:   {history}")
    print(f"  Dashboard: {dash}")
    print(f"  Dojo JSON: {dojo_path}")
    print("Open the dashboard HTML in a browser (no server required).")
    print("In the panel, switch Project between orders-api and orders-web.")

    if args.dojo_config:
        token = os.environ.get("DEFECTDOJO_API_TOKEN")
        if not token:
            print("DEFECTDOJO_API_TOKEN not set — skipping live DefectDojo sync")
            return 2
        config = Path(args.dojo_config)
        first = sync_report(report_path=api_report, config_path=config, token=token)
        print("First sync:", json.dumps(first.to_dict(), indent=2))
        if first.ok and first.test_id:
            import yaml

            cfg = yaml.safe_load(config.read_text(encoding="utf-8"))
            cfg["test_id"] = first.test_id
            tmp_cfg = out / "dojo-reimport.yml"
            tmp_cfg.write_text(yaml.safe_dump(cfg), encoding="utf-8")
            second = sync_report(report_path=api_report, config_path=tmp_cfg, token=token)
            print("Reimport sync:", json.dumps(second.to_dict(), indent=2))
            if (second.ok and first.test_id == second.test_id and first.finding_count is not None
                    and first.finding_count == second.finding_count):
                print("Reimport preserved Test id and finding count.")
            else:
                print("Reimport counts/ids differed — inspect DefectDojo UI.")
                return 2
            return 0
        return 2
    print("Live DefectDojo sync skipped (pass --dojo-config and set DEFECTDOJO_API_TOKEN).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
