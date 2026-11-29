from __future__ import annotations

from devsecops_toolkit.adapters.registry import all_adapters


def collect_doctor_report() -> dict:
    scanners = [adapter.doctor() for adapter in all_adapters()]
    available = sum(1 for s in scanners if s.get("available"))
    return {
        "scanners": scanners,
        "summary": {
            "total": len(scanners),
            "available": available,
            "missing": len(scanners) - available,
        },
        "notes": [
            "File scans work locally when the required scanners are installed.",
            "GitHub Actions, Azure DevOps, DefectDojo, and Docker are not required for filesystem scans.",
            "Dependency audits may query external advisory services (npm registry, NuGet, PyPI, Trivy DBs).",
            "Private package metadata may be sent to those services depending on the scanner configuration.",
        ],
    }
