from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from devsecops_toolkit import __version__
from devsecops_toolkit.adapters.runner import run_scan
from devsecops_toolkit.detect import detect_components
from devsecops_toolkit.doctor import collect_doctor_report
from devsecops_toolkit.gitinfo import detect_branch, detect_commit
from devsecops_toolkit.integrations.defectdojo import export_generic_findings, sync_report
from devsecops_toolkit.policy import evaluate_policy, load_policy
from devsecops_toolkit.reports import load_reports, write_dashboard, write_reports

console = Console(stderr=False)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="devsecops-toolkit",
        description="Defensive DevSecOps CLI for local project scanning and reporting.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("doctor", help="Show installed scanners, versions, and available checks")

    detect = sub.add_parser("detect", help="Detect technologies and components (no scanners required)")
    detect.add_argument("--path", required=True, help="Path to the project root")
    detect.add_argument("--json", action="store_true", help="Emit JSON")

    scan = sub.add_parser("scan", help="Scan project files and write reports")
    _add_scan_identity_args(scan)
    scan.add_argument("--path", required=True, help="Path to the project root")
    scan.add_argument("--output", required=True, help="Directory for reports")
    scan.add_argument("--policy", help="Path to policy YAML (default: built-in report mode)")
    scan.add_argument("--zap-report", help="Optional OWASP ZAP JSON report to import")
    scan.add_argument(
        "--scan-git-history",
        action="store_true",
        help="Ask Gitleaks to scan git history (default: working tree only)",
    )
    scan.add_argument(
        "--keep-scanner-outputs",
        action="store_true",
        help="Also write sanitized per-scanner diagnostics under diagnostics/ (off by default)",
    )
    scan.add_argument(
        "--no-dashboard",
        action="store_true",
        help="Skip dashboard.html generation (report.json and summary.md still written)",
    )

    image = sub.add_parser("scan-image", help="Scan a built container image with Trivy")
    _add_scan_identity_args(image)
    image.add_argument("--image", required=True, help="Image reference, preferably with digest")
    image.add_argument("--output", required=True, help="Directory for reports")
    image.add_argument("--policy", help="Path to policy YAML")
    image.add_argument(
        "--path",
        default=".",
        help="Working directory context (default: current directory)",
    )
    image.add_argument(
        "--keep-scanner-outputs",
        action="store_true",
        help="Also write sanitized per-scanner diagnostics under diagnostics/",
    )
    image.add_argument("--no-dashboard", action="store_true", help="Skip dashboard.html")

    dash = sub.add_parser(
        "dashboard",
        help="Build a static HTML dashboard from one or more report.json files",
    )
    dash.add_argument(
        "--input",
        required=True,
        help="Path to a report.json file or a directory containing report.json files",
    )
    dash.add_argument("--output", required=True, help="Directory for dashboard.html")

    dojo = sub.add_parser("defectdojo", help="DefectDojo export and sync commands")
    dojo_sub = dojo.add_subparsers(dest="dojo_command", required=True)

    dojo_export = dojo_sub.add_parser(
        "export",
        help="Convert report.json to DefectDojo Generic Findings Import JSON (offline)",
    )
    dojo_export.add_argument("--report", required=True, help="Path to toolkit report.json")
    dojo_export.add_argument("--output", required=True, help="Output JSON path")

    dojo_sync = dojo_sub.add_parser(
        "sync",
        help="Import/reimport findings into DefectDojo using API v2 (token via env)",
    )
    dojo_sync.add_argument("--report", required=True, help="Path to toolkit report.json")
    dojo_sync.add_argument("--config", required=True, help="Path to DefectDojo YAML config")
    dojo_sync.add_argument(
        "--export-output",
        help="Optional path for the Generic Findings JSON (default: beside report)",
    )

    return parser


def _add_scan_identity_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--project-id",
        help="Stable logical project id for history/dashboard (defaults to folder name)",
    )
    parser.add_argument(
        "--branch",
        help="Branch name of the scanned target (defaults to git branch when available)",
    )
    parser.add_argument(
        "--repository",
        help="Repository identity/alias for the scanned target",
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "doctor":
            return cmd_doctor()
        if args.command == "detect":
            return cmd_detect(args)
        if args.command == "scan":
            return cmd_scan(args)
        if args.command == "scan-image":
            return cmd_scan_image(args)
        if args.command == "dashboard":
            return cmd_dashboard(args)
        if args.command == "defectdojo":
            if args.dojo_command == "export":
                return cmd_dojo_export(args)
            if args.dojo_command == "sync":
                return cmd_dojo_sync(args)
        parser.error(f"unknown command: {args.command}")
        return 2
    except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
        console.print(f"[red]error:[/red] {exc}")
        return 2
    except KeyboardInterrupt:
        console.print("[red]interrupted[/red]")
        return 2


def cmd_doctor() -> int:
    report = collect_doctor_report()
    table = Table(title="DevSecOps Toolkit — doctor")
    table.add_column("Scanner")
    table.add_column("Category")
    table.add_column("Available")
    table.add_column("Version")
    table.add_column("Path")
    for item in report["scanners"]:
        table.add_row(
            item["scanner"],
            item["category"],
            "yes" if item["available"] else "no",
            item.get("version") or "-",
            item.get("path") or "-",
        )
    console.print(table)
    summary = report["summary"]
    console.print(
        f"Available: {summary['available']}/{summary['total']} "
        f"(missing: {summary['missing']})"
    )
    for note in report["notes"]:
        console.print(f"- {note}")
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    components = detect_components(root)
    if args.json:
        print(json.dumps([c.to_dict() for c in components], indent=2))
        return 0

    if not components:
        console.print("No supported components detected.")
        return 0

    table = Table(title=f"Detected components in {root}")
    table.add_column("Name")
    table.add_column("Technology")
    table.add_column("Path")
    table.add_column("Evidence")
    for component in components:
        evidence = "; ".join(f"{e.kind}:{e.path}" for e in component.evidence[:3])
        table.add_row(component.name, component.technology, component.path, evidence)
    console.print(table)
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    output = Path(args.output).resolve()
    policy = load_policy(args.policy)
    components = detect_components(root)
    runs = run_scan(
        root=root,
        output_dir=output,
        components=components,
        policy=policy,
        extra={
            "zap_report": args.zap_report,
            "scan_git_history": args.scan_git_history,
            "keep_scanner_outputs": args.keep_scanner_outputs,
        },
    )
    decision = evaluate_policy(policy, runs)
    commit = detect_commit(root)
    branch = args.branch or detect_branch(root)
    write_reports(
        output_dir=output,
        root=root,
        components=components,
        runs=runs,
        policy=policy,
        decision=decision,
        commit=commit,
        project_id=args.project_id,
        branch=branch,
        repository=args.repository,
        write_html=not args.no_dashboard,
    )
    console.print(f"Reports written to {output}")
    console.print(f"Exit decision: {decision.exit_code} — {'; '.join(decision.reasons)}")
    return decision.exit_code


def cmd_scan_image(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    output = Path(args.output).resolve()
    policy = load_policy(args.policy)
    components = detect_components(root) if root.is_dir() else []
    runs = run_scan(
        root=root if root.is_dir() else Path.cwd(),
        output_dir=output,
        components=components,
        policy=policy,
        image=args.image,
        image_only=True,
        extra={"keep_scanner_outputs": args.keep_scanner_outputs},
    )
    decision = evaluate_policy(policy, runs)
    commit = detect_commit(root) if root.is_dir() else None
    branch = args.branch or (detect_branch(root) if root.is_dir() else None)
    write_reports(
        output_dir=output,
        root=root if root.is_dir() else Path.cwd(),
        components=components,
        runs=runs,
        policy=policy,
        decision=decision,
        commit=commit,
        project_id=args.project_id,
        branch=branch,
        repository=args.repository,
        write_html=not args.no_dashboard,
    )
    console.print(f"Image reports written to {output}")
    console.print(f"Exit decision: {decision.exit_code} — {'; '.join(decision.reasons)}")
    return decision.exit_code


def cmd_dashboard(args: argparse.Namespace) -> int:
    reports = load_reports(Path(args.input))
    output = Path(args.output).resolve()
    target = write_dashboard(reports=reports, output_dir=output)
    console.print(f"Dashboard written to {target}")
    console.print(f"Loaded {len(reports)} report(s)")
    return 0


def cmd_dojo_export(args: argparse.Namespace) -> int:
    report_path = Path(args.report).resolve()
    output = Path(args.output).resolve()
    payload = export_generic_findings(report_path, output=output)
    console.print(f"DefectDojo export written to {output}")
    console.print(f"Findings: {len(payload.get('findings') or [])}")
    return 0


def cmd_dojo_sync(args: argparse.Namespace) -> int:
    result = sync_report(
        report_path=Path(args.report).resolve(),
        config_path=Path(args.config).resolve(),
        export_path=Path(args.export_output).resolve() if args.export_output else None,
    )
    console.print(json.dumps(result.to_dict(), indent=2))
    if not result.ok:
        # Sync failure must be visible but must not erase scan reports.
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
