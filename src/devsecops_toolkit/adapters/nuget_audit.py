from __future__ import annotations

from devsecops_toolkit.adapters.base import AdapterContext, ScannerAdapter
from devsecops_toolkit.adapters.common import (
    expect_json,
    fingerprint,
    keep_scanner_outputs,
    map_severity,
    missing_tool_run,
    require_list_field,
    status_from_findings,
    timed_run,
    tool_version,
    write_raw,
)
from devsecops_toolkit.models import Category, Finding, RunStatus, ScannerRun
from devsecops_toolkit.process import which


class NugetAuditAdapter(ScannerAdapter):
    name = "nuget-audit"
    category = Category.DEPENDENCIES
    executable = "dotnet"

    def is_applicable(self, ctx: AdapterContext) -> bool:
        return any(c.technology in {"dotnet", "dotnet-solution"} for c in ctx.components)

    def run(self, ctx: AdapterContext) -> ScannerRun:
        if which(self.executable) is None:
            return missing_tool_run(self.name, self.category, self.executable)

        projects = [c for c in ctx.components if c.technology == "dotnet"]
        findings: list[Finding] = []
        messages: list[str] = []
        component_results: list[dict] = []
        duration_total = 0
        version = tool_version(self.executable)
        keep = keep_scanner_outputs(ctx.extra)

        for component in projects:
            project_file = component.metadata.get("project_file")
            if not project_file:
                continue

            label = component.path or component.name
            if not component.metadata.get("resolved_versions_available"):
                component_results.append(
                    {
                        "component": component.id,
                        "path": component.path,
                        "status": "prerequisite_missing",
                        "detail": "missing packages.lock.json / project.assets.json",
                    }
                )
                messages.append(
                    f"incomplete:{label} (missing restore data; will not run restore)"
                )
                continue

            target = str((ctx.root / project_file).resolve())
            argv = [
                self.executable,
                "list",
                target,
                "package",
                "--vulnerable",
                "--include-transitive",
                "--format",
                "json",
                "--no-restore",
            ]
            result, duration = timed_run(argv, cwd=str(ctx.root), timeout=ctx.timeout_seconds)
            duration_total += duration

            safe_name = component.path.replace("/", "_").replace("\\", "_") or "root"
            write_raw(
                ctx.output_dir,
                self.name,
                f"{safe_name}.json",
                result.stdout or "",
                enabled=keep,
            )

            if result.timed_out:
                component_results.append(
                    {
                        "component": component.id,
                        "path": component.path,
                        "status": "error",
                        "detail": "timeout",
                    }
                )
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=version,
                    findings=findings,
                    message=f"dotnet list package timed out after {ctx.timeout_seconds}s",
                    duration_ms=duration_total,
                    component_ids=[c.id for c in projects],
                    component_results=component_results,
                )

            # Non-zero exit is an operational failure for this project (e.g. exit 2),
            # even when JSON parses with an empty projects array.
            if result.returncode != 0:
                parsed = expect_json(result.stdout, expect_type=dict)
                detail = f"exit {result.returncode}"
                if parsed.ok and isinstance(parsed.data, dict):
                    projects_field, err = require_list_field(parsed.data, "projects")
                    if err:
                        detail = f"{detail}; {err}"
                    elif projects_field is not None and len(projects_field) == 0:
                        detail = f"{detail}; projects list empty"
                else:
                    detail = f"{detail}; {parsed.error or 'unreadable JSON'}"
                component_results.append(
                    {
                        "component": component.id,
                        "path": component.path,
                        "status": "error",
                        "detail": detail,
                    }
                )
                messages.append(f"error:{label} ({detail})")
                continue

            parsed = expect_json(result.stdout, expect_type=dict)
            if not parsed.ok:
                component_results.append(
                    {
                        "component": component.id,
                        "path": component.path,
                        "status": "error",
                        "detail": parsed.error,
                    }
                )
                messages.append(f"error:{label} ({parsed.error})")
                continue

            assert isinstance(parsed.data, dict)
            projects_data, field_error = require_list_field(parsed.data, "projects")
            if field_error:
                component_results.append(
                    {
                        "component": component.id,
                        "path": component.path,
                        "status": "error",
                        "detail": field_error,
                    }
                )
                messages.append(f"error:{label} ({field_error})")
                continue

            assert projects_data is not None
            for proj in projects_data:
                if not isinstance(proj, dict):
                    continue
                for fw in proj.get("frameworks") or []:
                    if not isinstance(fw, dict):
                        continue
                    for bucket, direct in (
                        ("topLevelPackages", True),
                        ("transitivePackages", False),
                    ):
                        for pkg in fw.get(bucket) or []:
                            if not isinstance(pkg, dict):
                                continue
                            for vuln in pkg.get("vulnerabilities") or []:
                                if not isinstance(vuln, dict):
                                    continue
                                advisory = str(
                                    vuln.get("advisoryurl")
                                    or vuln.get("url")
                                    or vuln.get("advisoryId")
                                    or pkg.get("id")
                                )
                                pkg_id = str(pkg.get("id") or "")
                                installed = str(pkg.get("resolvedVersion") or "")
                                findings.append(
                                    Finding(
                                        tool=self.name,
                                        category=self.category.value,
                                        severity=map_severity(
                                            str(vuln.get("severity") or "high")
                                        ),
                                        rule_id=advisory,
                                        title=f"{pkg_id}@{installed}" if installed else pkg_id,
                                        component=component.id,
                                        path=component.path,
                                        package=pkg_id or None,
                                        installed_version=installed or None,
                                        fixed_version=None,
                                        message=(
                                            f"{'direct' if direct else 'transitive'} dependency"
                                        ),
                                        remediation=(
                                            f"Review advisory {advisory} and upgrade {pkg_id}"
                                            if pkg_id
                                            else None
                                        ),
                                        fingerprint=fingerprint(
                                            self.name,
                                            pkg_id,
                                            installed,
                                            advisory,
                                            component.path,
                                        ),
                                        extra={
                                            "direct": direct,
                                            "advisoryUrl": advisory,
                                        },
                                    )
                                )

            component_results.append(
                {
                    "component": component.id,
                    "path": component.path,
                    "status": "completed",
                    "detail": "ok",
                }
            )
            messages.append(f"completed:{label}")

        completed = [r for r in component_results if r["status"] == "completed"]
        incomplete = [r for r in component_results if r["status"] != "completed"]

        if not component_results:
            status = RunStatus.NOT_APPLICABLE
        elif incomplete and not completed:
            if all(r["status"] == "prerequisite_missing" for r in incomplete):
                status = RunStatus.PREREQUISITE_MISSING
            else:
                status = RunStatus.ERROR
        elif incomplete and completed:
            # Partial monorepo coverage must not look fully completed.
            status = RunStatus.ERROR
        else:
            status = status_from_findings(findings)

        return ScannerRun(
            scanner=self.name,
            category=self.category,
            status=status,
            version=version,
            findings=findings,
            duration_ms=duration_total,
            message="; ".join(messages) if messages else None,
            component_ids=[c.id for c in projects],
            component_results=component_results,
        )
