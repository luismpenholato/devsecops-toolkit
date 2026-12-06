# Scanner adapters

`doctor` lists the scanner executables available on the current machine. `detect --path ./app` lists supported components in a checkout. During a scan, check the status of each adapter in `report.json`. A missing prerequisite leaves a gap in coverage.

| Adapter | Category | Executable | Needs | Network / credentials | Notes |
| ------- | -------- | ---------- | ----- | --------------------- | ----- |
| `semgrep` | code | `semgrep` | binary | may download rules (`--config auto`) | Empty or invalid JSON produces an error |
| `dax-safety` | code | _(built-in)_ | DAX files | no | Detects risky dynamic DAX construction; it does not treat DAX as SQL |
| `bandit` | code | `bandit` | binary | no | Python trees only |
| `nuget-audit` | dependencies | `dotnet` | SDK + lockfile or `project.assets.json` | advisory data via configured feeds | Always passes `--no-restore`; never restores |
| `npm-audit` | dependencies | `npm` | `package-lock.json` | npm registry | Skips yarn/pnpm/bun lockfiles |
| `pip-audit` | dependencies | `pip-audit` | `requirements*.txt` | PyPI advisories | Reads detected requirements files; Trivy covers Poetry, Pipenv, uv, PDM, and pyproject-only projects |
| `trivy-fs` | dependencies | `trivy` | binary | vulnerability DBs | |
| `gitleaks` | secrets | `gitleaks` | binary | no | A missing findings report produces an error |
| `hadolint` | dockerfile | `hadolint` | binary | no | |
| `checkov` | infrastructure | `checkov` | binary | may pull policies | |
| `trivy-image` | image | `trivy` | binary + image | vulnerability DBs | Explicit `scan-image` only |
| `zap-import` | runtime | _(import)_ | external ZAP JSON | no | Never probes URLs from source |

## Default CI baseline

Azure template / GitHub consumer examples install **Gitleaks** and **Bandit** by default. Other checks use tools already on the agent or installed separately.

## Published outputs

The CI examples publish `report.json`, `summary.md`, and `dashboard.html` when available. Optional `--keep-scanner-outputs` writes sanitized files under `diagnostics/`.

Use `scan --zap-report ./zap.json` to import an existing ZAP report alongside repository checks. For a built container image, use `devsecops-toolkit scan-image --image my-app:local --output ./image-reports` on a machine with Trivy and access to the image.
