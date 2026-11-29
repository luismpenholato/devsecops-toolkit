from __future__ import annotations

from devsecops_toolkit.adapters.base import AdapterContext, ScannerAdapter
from devsecops_toolkit.adapters.common import (
    fingerprint,
    keep_scanner_outputs,
    map_severity,
    missing_tool_run,
    parse_json_safe,
    status_from_findings,
    timed_run,
    tool_version,
    write_raw,
)
from devsecops_toolkit.models import Category, Finding, RunStatus, ScannerRun
from devsecops_toolkit.process import which


class NpmAuditAdapter(ScannerAdapter):
    name = "npm-audit"
    category = Category.DEPENDENCIES
    executable = "npm"

    def is_applicable(self, ctx: AdapterContext) -> bool:
        return any(
            c.ecosystem == "javascript"
            and not c.metadata.get("skip_duplicate_audit")
            and c.metadata.get("package_manager") == "npm"
            for c in ctx.components
        )

    def run(self, ctx: AdapterContext) -> ScannerRun:
        if which(self.executable) is None:
            return missing_tool_run(self.name, self.category, self.executable)

        targets = [
            c
            for c in ctx.components
            if c.ecosystem == "javascript"
            and not c.metadata.get("skip_duplicate_audit")
            and c.metadata.get("package_manager") == "npm"
        ]
        gaps = [
            c
            for c in ctx.components
            if c.ecosystem == "javascript"
            and c.metadata.get("package_manager") in {"pnpm", "yarn", "bun"}
            and not c.metadata.get("skip_duplicate_audit")
        ]

        findings: list[Finding] = []
        messages: list[str] = []
        duration_total = 0
        raw_parts: list[str] = []

        for gap in gaps:
            messages.append(
                f"package manager '{gap.metadata.get('package_manager')}' detected at {gap.path}; "
                "npm audit skipped (incompatible lockfile)"
            )

        for component in targets:
            project_dir = (ctx.root / component.path).resolve()
            lockfile = component.metadata.get("lockfile")
            if not lockfile:
                messages.append(
                    f"npm audit skipped for {component.path}: lockfile missing "
                    "(will not install dependencies)"
                )
                continue

            argv = [self.executable, "audit", "--json", "--omit=dev"]
            # Prefer production audit without mutating the tree; --package-lock-only avoids install.
            argv = [self.executable, "audit", "--json", "--package-lock-only"]
            result, duration = timed_run(argv, cwd=str(project_dir), timeout=ctx.timeout_seconds)
            duration_total += duration
            raw_parts.append(result.stdout or result.stderr)
            if result.timed_out:
                return ScannerRun(
                    scanner=self.name,
                    category=self.category,
                    status=RunStatus.ERROR,
                    version=tool_version(self.executable),
                    message=f"npm audit timed out after {ctx.timeout_seconds}s",
                    duration_ms=duration_total,
                )

            data = parse_json_safe(result.stdout)
            if data is None:
                messages.append(
                    f"npm audit invalid JSON for {component.path} (exit {result.returncode})"
                )
                continue
            if not isinstance(data, dict):
                messages.append(f"npm audit JSON root must be an object for {component.path}")
                continue

            # npm audit v7+ uses "vulnerabilities" map
            vulns = data.get("vulnerabilities")
            if vulns is None and "vulnerabilities" in data:
                messages.append(f"npm audit 'vulnerabilities' is null for {component.path}")
                continue
            if isinstance(vulns, dict):
                for name, meta in vulns.items():
                    via = meta.get("via") or []
                    advisory_ids = []
                    for entry in via:
                        if isinstance(entry, dict):
                            advisory_ids.append(str(entry.get("source") or entry.get("url") or "advisory"))
                        else:
                            advisory_ids.append(str(entry))
                    rule_id = advisory_ids[0] if advisory_ids else str(meta.get("url") or name)
                    is_direct = bool(meta.get("isDirect"))
                    fixed = _fix_from_via(via)
                    installed = str(meta.get("version") or meta.get("range") or "")
                    findings.append(
                        Finding(
                            tool=self.name,
                            category=self.category.value,
                            severity=map_severity(str(meta.get("severity") or "moderate")),
                            rule_id=str(rule_id),
                            title=f"{name}@{installed or '?'}",
                            component=component.id,
                            path=component.path,
                            package=name,
                            installed_version=installed or None,
                            fixed_version=fixed,
                            message=f"{'direct' if is_direct else 'transitive'} dependency",
                            remediation=(
                                f"Upgrade {name} to {fixed}" if fixed else f"Review npm advisory {rule_id}"
                            ),
                            fingerprint=fingerprint(
                                self.name, name, installed, str(rule_id), component.path
                            ),
                            extra={"direct": is_direct},
                        )
                    )
            else:
                # Older npm format
                advisories = data.get("advisories") or {}
                for adv in advisories.values():
                    findings.append(
                        Finding(
                            tool=self.name,
                            category=self.category.value,
                            severity=map_severity(str(adv.get("severity"))),
                            rule_id=str(adv.get("id") or adv.get("cwe") or "advisory"),
                            title=str(adv.get("title") or adv.get("module_name")),
                            component=component.id,
                            path=component.path,
                            package=adv.get("module_name"),
                            installed_version=str((adv.get("findings") or [{}])[0].get("version") or ""),
                            fixed_version=str(adv.get("patched_versions") or "") or None,
                            fingerprint=fingerprint(self.name, str(adv.get("id")), component.path),
                        )
                    )

        raw_path = write_raw(
            ctx.output_dir, self.name, "npm-audit.json", "\n".join(raw_parts) or "{}",
            enabled=keep_scanner_outputs(ctx.extra),
        )
        parse_errors = [
            m
            for m in messages
            if "invalid JSON" in m or "must be an object" in m or "is null" in m
        ]
        if parse_errors:
            status = RunStatus.ERROR
        elif not targets and gaps:
            status = RunStatus.NOT_APPLICABLE
        elif not targets and not gaps:
            status = RunStatus.NOT_APPLICABLE
        elif all("skipped" in m for m in messages) and not findings and targets:
            status = RunStatus.PREREQUISITE_MISSING
        else:
            status = status_from_findings(findings)

        return ScannerRun(
            scanner=self.name,
            category=self.category,
            status=status,
            version=tool_version(self.executable),
            findings=findings,
            duration_ms=duration_total,
            raw_report_path=str(raw_path),
            message="; ".join(messages) if messages else None,
            component_ids=[c.id for c in targets],
        )


def _fix_from_via(via: list) -> str | None:
    for entry in via:
        if isinstance(entry, dict):
            rng = entry.get("range")
            if isinstance(rng, str) and rng.startswith(">="):
                return rng.lstrip(">= ").split(" ")[0]
            fix = entry.get("fixAvailable")
            if isinstance(fix, str):
                return fix
    return None
