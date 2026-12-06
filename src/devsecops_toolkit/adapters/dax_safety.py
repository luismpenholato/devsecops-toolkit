from __future__ import annotations

import re

from devsecops_toolkit.adapters.base import AdapterContext, ScannerAdapter
from devsecops_toolkit.adapters.common import fingerprint, map_severity, status_from_findings, tool_version
from devsecops_toolkit.detect.ignore import iter_files
from devsecops_toolkit.models import Category, Finding, ScannerRun


class DaxSafetyAdapter(ScannerAdapter):
    """Detect risky dynamic DAX construction without treating DAX as SQL."""

    name = "dax-safety"
    category = Category.CODE
    executable = "built-in"

    def doctor(self) -> dict:
        return {
            "scanner": self.name,
            "executable": self.executable,
            "available": True,
            "path": self.executable,
            "version": "built-in",
            "category": self.category.value,
        }

    def is_applicable(self, ctx: AdapterContext) -> bool:
        return any(c.technology == "powerbi-dax" for c in ctx.components)

    def run(self, ctx: AdapterContext) -> ScannerRun:
        findings: list[Finding] = []
        files = sorted(
            path
            for path in iter_files(ctx.root)
            if path.is_file() and path.suffix.lower() in {".dax", ".daxquery"}
        )
        for path in files:
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for line_number, line in enumerate(lines, start=1):
                if not _looks_like_dynamic_dax(line):
                    continue
                high_risk = bool(re.search(r"\b(EVALUATE|FILTER|TREATAS)\b", line, re.IGNORECASE))
                rule_id = "dax.dynamic-query-construction" if high_risk else "dax.dynamic-expression"
                rel = str(path.relative_to(ctx.root)).replace("\\", "/")
                findings.append(
                    Finding(
                        tool=self.name,
                        category=self.category.value,
                        severity=map_severity("high" if high_risk else "medium"),
                        rule_id=rule_id,
                        title="Potential unsafe dynamic DAX query construction",
                        path=rel,
                        line=line_number,
                        message=(
                            "DAX text is built with string concatenation near a query/filter expression. "
                            "DAX is not SQL, but untrusted values can change filter semantics or generate "
                            "unsafe downstream queries. Use typed parameters and allowlists."
                        ),
                        remediation="Replace concatenated query text with typed parameters and strict allowlists.",
                        fingerprint=fingerprint(self.name, rule_id, rel, str(line_number)),
                        confidence="medium",
                    )
                )

        return ScannerRun(
            scanner=self.name,
            category=self.category,
            status=status_from_findings(findings),
            version=tool_version(self.executable),
            findings=findings,
            message="DAX-specific static safety checks; this is not an SQL parser",
            component_ids=[c.id for c in ctx.components if c.technology == "powerbi-dax"],
        )


def _looks_like_dynamic_dax(line: str) -> bool:
    if "&" not in line or re.search(r"\bCONCATENATEX\b", line, re.IGNORECASE):
        return False
    return bool(
        re.search(
            r"\b(EVALUATE|FILTER|TREATAS|SELECTEDVALUE|USERPRINCIPALNAME|USERNAME)\b",
            line,
            re.IGNORECASE,
        )
    )
