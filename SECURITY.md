# Security Policy

## Security model

The CLI reads the selected checkout and invokes installed scanners. A normal repository scan analyzes files on disk. Runtime findings can be imported from a ZAP JSON report with `--zap-report`.

### Data handling

- The CLI writes reports to the directory passed to `--output`. The CI examples publish selected files as build artifacts.
- Scanners can contact external services for rules, vulnerability databases, or package advisories. Registry requests may disclose package names and versions.
- `defectdojo export` writes a local JSON file. `defectdojo sync` sends findings to the DefectDojo instance in the configuration file using an API token from the environment.
- Reports can contain paths, package versions, URLs, and remediation details even after redaction. Restrict artifact access to the intended readers. `--keep-scanner-outputs` also retains sanitized scanner diagnostics.

## Supported versions

Security fixes are provided for the latest release on the `main` branch and the latest GitHub release tag.

## Reporting a vulnerability

Please **do not** open a public GitHub issue with exploit details.

Prefer a private [GitHub Security Advisory](https://github.com/luismpenholato/devsecops-toolkit/security/advisories/new) when available, or contact the maintainer through the repository without publishing exploit details.

Include:

- Description of the issue
- Steps to reproduce
- Impact assessment
- Suggested fix (if any)

## Out of scope

- Vulnerabilities in third-party scanners themselves (report upstream)
- Findings produced against intentionally vulnerable teaching fixtures
