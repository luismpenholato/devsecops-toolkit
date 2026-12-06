from __future__ import annotations

import json
from pathlib import Path
from typing import Any

COMPLETED = {"completed_clean", "completed_with_findings"}


def detect_js(root: Path) -> dict[str, Any]:
    npm_lock = next((name for name in ("package-lock.json", "npm-shrinkwrap.json") if (root / name).is_file()), None)
    if npm_lock:
        reason = f"{npm_lock} detected"
        if (root / "yarn.lock").is_file():
            reason += "; yarn.lock ignored because package-lock.json has priority"
        return {"scanner": "npm-audit", "manager": "npm", "lockfile": npm_lock, "reason": reason}
    if (root / "yarn.lock").is_file():
        return {"scanner": "trivy-fs", "manager": "yarn", "lockfile": "yarn.lock", "reason": "yarn.lock detected"}
    if (root / "package.json").is_file():
        return {"scanner": None, "manager": None, "lockfile": None, "reason": "package.json has no lockfile"}
    return {"scanner": None, "manager": None, "lockfile": None, "reason": "no JavaScript manifest at repository root"}


def verify_js(
    report: dict[str, Any],
    expectation: dict[str, Any],
    report_dir: Path | None = None,
    trivy_native: Path | None = None,
) -> dict[str, Any]:
    scanner = expectation.get("scanner")
    lockfile = str(expectation.get("lockfile") or "")
    if not scanner:
        return {
            "ok": False,
            "scanner": None,
            "status": "expectation_missing",
            "detail": expectation.get("reason"),
            "needs_trivy_evidence_probe": False,
        }
    run = next((item for item in report.get("runs") or [] if item.get("scanner") == scanner), None)
    if run is None:
        return {
            "ok": False,
            "scanner": scanner,
            "status": "missing_run",
            "detail": f"expected scanner '{scanner}' is missing",
            "needs_trivy_evidence_probe": scanner == "trivy-fs",
        }
    status = str(run.get("status") or "")
    if status not in COMPLETED:
        return {
            "ok": False,
            "scanner": scanner,
            "status": status,
            "detail": run.get("message") or f"{scanner} incomplete",
            "needs_trivy_evidence_probe": False,
        }
    if scanner == "npm-audit":
        return {
            "ok": True,
            "scanner": scanner,
            "status": status,
            "detail": expectation.get("reason"),
            "needs_trivy_evidence_probe": False,
        }
    candidates = [trivy_native] if trivy_native else []
    if not trivy_native:
        if report_dir is not None:
            candidate = report_dir / "diagnostics" / "trivy-fs" / "trivy-fs.json"
            if candidate.is_file():
                candidates.append(candidate)
    for candidate in candidates:
        try:
            payload = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        for item in payload.get("Results") or []:
            target = str(item.get("Target") or "").replace("\\", "/").lower()
            pkg_type = str(item.get("Type") or "").lower()
            if lockfile.lower() in target or (pkg_type == "yarn" and lockfile == "yarn.lock"):
                return {
                    "ok": True,
                    "scanner": scanner,
                    "status": status,
                    "detail": f"Trivy processed {lockfile}",
                    "needs_trivy_evidence_probe": False,
                }
    for finding in run.get("findings") or []:
        if lockfile.lower() in str(finding.get("path") or "").replace("\\", "/").lower():
            return {
                "ok": True,
                "scanner": scanner,
                "status": status,
                    "detail": f"finding references {lockfile}",
                "needs_trivy_evidence_probe": False,
            }
    return {
        "ok": False,
        "scanner": scanner,
        "status": status,
        "detail": f"{scanner} completed, but there is no evidence that {lockfile} was processed",
        "needs_trivy_evidence_probe": True,
    }


def verify_nuget(report: dict[str, Any]) -> dict[str, Any]:
    run = next((item for item in report.get("runs") or [] if item.get("scanner") == "nuget-audit"), None)
    if run is None:
        return {
            "ok": False,
            "scanner": "nuget-audit",
            "status": "missing_run",
            "detail": "nuget-audit is missing",
            "pending_projects": [],
        }
    pending = [
        f"{item.get('path') or item.get('component') or '?'}: {item.get('detail') or item.get('status')}"
        for item in run.get("componentResults") or []
        if str(item.get("status") or "") not in COMPLETED | {"completed", "ok", "success"}
    ]
    status = str(run.get("status") or "")
    ok = status in COMPLETED and not pending
    detail = "nuget-audit completed" if ok else run.get("message") or f"nuget-audit incomplete ({status})"
    if pending:
        detail += "; pending: " + "; ".join(pending)
    return {"ok": ok, "scanner": "nuget-audit", "status": status, "detail": detail, "pending_projects": pending}
