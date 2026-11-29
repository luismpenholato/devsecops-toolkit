# Changelog

All notable changes to this project are documented in this file.

## 0.2.0

- Generate `dashboard.html` alongside the JSON and Markdown reports, or use `dashboard` to aggregate stored runs by project and branch.
- Export findings offline in DefectDojo Generic Findings Import format. Use `defectdojo sync` for API import and reimport.
- Include project identity, remediation guidance, and occurrence locations in reports. Import ZAP alerts with their reported risk and instances.
- Publish the dashboard in the GitHub Actions and Azure Pipelines examples. The Azure consumer example also aggregates reports from multiple repositories.

## 0.1.0 - 2026-03-29

### Added

- Initial Python CLI (`devsecops-toolkit`) with `doctor`, `detect`, `scan`, and `scan-image`.
- Technology detection for .NET, JavaScript/TypeScript (Angular/React/Node), Python, Dockerfiles, and IaC markers.
- Scanner adapters: Semgrep, Bandit, NuGet audit, npm audit, pip-audit, Trivy (fs/image), Gitleaks, Hadolint, Checkov, ZAP JSON import.
- Policy engine with `report` / `enforce` modes, exceptions with expiry, and exit codes `0` / `1` / `2`.
- Reports: `report.json`, `summary.md`, and per-scanner folders with secret redaction.
- CI workflow and consumer GitHub Actions example (sibling checkouts).
- Azure Pipelines reusable template (`azure-pipelines/templates/scan-repositories.yml`) and central consumer example.

### Fixed

- Policy exceptions that filter by `package` or `path` no longer match findings missing those fields.
- GitHub Actions consumer example no longer scans toolkit sources mixed into the application tree.
- Azure template no longer combines `checkout: none` with explicit checkouts.
- Invalid/empty scanner JSON is recorded as `error`, never as a clean empty findings list.
- NuGet audit skips projects without restore data and always passes `--no-restore`.
- Recursive JSON redaction for nested sensitive fields; default publish is `report.json` + `summary.md` only.
- Summary headline highlights coverage when no applicable checks completed.
