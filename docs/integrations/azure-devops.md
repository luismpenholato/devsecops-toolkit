# Azure Pipelines

Use a central pipeline to scan one or more Azure Repos repositories. Replace the example repository names and GitHub service connection, grant the pipeline read access to each checkout, and select an existing toolkit tag or commit. The template runs one Linux job per target. Each job checks out the toolkit and application in separate directories.

Canonical executable example: [`examples/azure-devops/azure-pipelines.yml`](../../examples/azure-devops/azure-pipelines.yml).

Reusable template: [`azure-pipelines/templates/scan-repositories.yml`](../../azure-pipelines/templates/scan-repositories.yml).

This repository does not configure any Azure DevOps organization.

## Parameters

| Parameter | Default | Meaning |
| --------- | ------- | ------- |
| `targets` | _(required)_ | List of `{ id, repository, projectId?, branch?, dojoConfigPath? }` — one job and artifact per target |
| `toolkitRepository` | `toolkit` | Alias of the toolkit GitHub resource |
| `policyPath` | `""` | Relative path in the **consumer** pipeline repo. Non-empty checks out `self` and passes `--policy`. Empty uses the CLI built-in default |
| `installBaseScanners` | `true` | Install Gitleaks + Bandit on Linux |
| `keepScannerOutputs` | `false` | Pass `--keep-scanner-outputs` (diagnostics only) |
| `syncDefectDojo` | `false` | After staging reports, sync with DefectDojo (`DEFECTDOJO_API_TOKEN` secret) |
| `dojoConfigPath` | `""` | Default path to the DefectDojo configuration in the pipeline repository. Override with `targets[].dojoConfigPath` for each target |
| `pythonVersion` | `3.12` | Agent Python |
| `vmImage` | `ubuntu-latest` | Agent image |

## Where to look after a run

1. **Pipeline summary** — Markdown from `summary.md` (`task.uploadsummary`).
2. **Artifacts** — download `security-reports-<targetId>` and open `dashboard.html` offline.
3. **DefectDojo** — when enabled, Product → Engagement → Test. Sync exit is separate from scan policy exit.
4. **Aggregate dashboard** — the consumer example combines available reports from the current pipeline run in the `aggregate-dashboard` artifact.

Use a unique `id` containing letters, digits, or underscores for each target. Set `repository` to its repository resource alias. The example uses `orders_api` for the job suffix and `ordersApi` for the checkout alias.

## Pinning revisions

Set `ref` independently on each `resources.repositories` entry. Jobs do **not** assume a shared branch name. Pass `projectId` / `branch` on each target so history keys stay stable across agents.

## Exit codes and artifacts

The scan step returns the CLI exit code (`0` / `1` / `2`). Later steps use `condition: always()` and publish **only when** `summary.md` + `report.json` exist.

Published by default: sanitized `report.json`, `summary.md`, and `dashboard.html`. Diagnostics remain excluded.

## Baseline coverage from the template

Installed when `installBaseScanners: true`: **Gitleaks**, **Bandit**.

Not installed by the template (add on the agent if needed): Semgrep, Checkov, Hadolint, Trivy, pip-audit, npm tooling beyond the agent image, extra .NET workloads.

Data prerequisites:

- **NuGet audit:** `packages.lock.json` or `project.assets.json` after a restore **you** perform (`--no-restore` is always passed).
- **npm audit:** compatible lockfile; toolkit never runs `npm install`.
