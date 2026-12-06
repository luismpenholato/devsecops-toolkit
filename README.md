# DevSecOps Toolkit

[![CI](https://img.shields.io/github/actions/workflow/status/luismpenholato/devsecops-toolkit/ci.yml?branch=main&label=CI)](https://github.com/luismpenholato/devsecops-toolkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)

DevSecOps Toolkit detects supported technologies in a project directory, runs the available security scanners, and reports findings and scan coverage. Use the same CLI for an application, a library, or a monorepo. In CI, scan each target repository after checkout.

Install the toolkit and scanners on your workstation or CI runner. Application repositories do not need a toolkit dependency.

## Install

Use Python 3.11 or later.

```bash
git clone https://github.com/luismpenholato/devsecops-toolkit.git
cd devsecops-toolkit
python -m pip install .
devsecops-toolkit --version
```

## Scan a project

From the toolkit checkout, try the included .NET sample. Replace its path with your own project or monorepo when you are ready.

```bash
devsecops-toolkit doctor
devsecops-toolkit detect --path ./examples/sample-targets/dotnet-angular/backend
devsecops-toolkit scan --path ./examples/sample-targets/dotnet-angular/backend --output ./reports --project-id orders-api --branch main
```

Read the coverage section in `reports/summary.md` to see which checks completed. `reports/report.json` contains the findings, scanner statuses, detected profiles, and policy decision. `reports/report.sarif` is available for code-scanning integrations. Open `reports/dashboard.html` in a browser to explore this run offline. Exit code `0` means the configured policy passed. Check coverage even when the finding count is zero. See [Exit codes](docs/exit-codes.md).

## Quick usage

```bash
# Show installed tools and detected technologies
devsecops-toolkit doctor
devsecops-toolkit detect --path ./my-project --json

# Scan: generate JSON, Markdown, SARIF, and dashboard
devsecops-toolkit scan --path ./my-project --output ./reports --project-id my-project --branch main

# Check which JavaScript dependency audit is expected
devsecops-toolkit coverage detect-js --path ./my-project --json

# Aggregate multiple reports and open the offline dashboard
devsecops-toolkit dashboard --input ./history --output ./panel
```

The toolkit selects applicable scanners from files, versions, lockfiles, and restore metadata. For a temporary exception, use a policy YAML with a justification and expiration date; do not disable the entire scanner.

## Explore multiple runs

Keep each run's `report.json` in a separate directory under a common root. To try this with synthetic data, run the demo from the toolkit checkout.

```powershell
python .\scripts\demo_local.py --output .\demo-output
Start-Process .\demo-output\panel\dashboard.html
```

To build the same dashboard from your own reports, run `devsecops-toolkit dashboard --input ./history --output ./panel`. See the [dashboard guide](docs/dashboard.md).

## Export findings to DefectDojo

```bash
devsecops-toolkit defectdojo export --report ./reports/report.json --output ./dojo.json
```

Export works offline. To import or reimport findings into a running instance, configure a Product and Engagement and supply an API token as described in the [DefectDojo guide](docs/integrations/defectdojo.md).

## CI integration

| Platform | Setup |
| --- | --- |
| GitHub Actions | Copy the [consumer workflow](examples/github-actions/consumer-scan.yml) into `.github/workflows/` in the application repository. Replace `OWNER` and set `ref` to an existing toolkit tag or commit. The workflow scans the `app/` checkout and uploads the `security-reports` artifact. |
| Azure Pipelines | Start with the [consumer pipeline](examples/azure-devops/azure-pipelines.yml). Declare the toolkit and target repositories, set their revisions, and authorize the GitHub service connection. The [Azure Pipelines guide](docs/integrations/azure-devops.md) describes the template parameters and artifacts. |

Both examples publish `report.json`, `report.sarif`, `summary.md`, and `dashboard.html` when generated. Diagnostic files created with `--keep-scanner-outputs` stay outside the published artifact.

## Reference

- [Scanner adapters and prerequisites](docs/adapters.md)
- [Scan policy and exceptions](docs/policy.md)
- [Repository setup for maintainers](docs/github-setup.md)
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

## License

[MIT](LICENSE).
