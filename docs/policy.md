# Policy

Policies are YAML documents. The built-in default uses `mode: report`.

Load a policy with `devsecops-toolkit scan --path ./app --output ./reports --policy ./examples/policies/report.yml`. The [built-in policy](../src/devsecops_toolkit/policy/default_policy.yml) enables all categories, uses a 300-second scanner timeout, and has no required scanners or exceptions.

## Fields

| Field | Description |
| ----- | ----------- |
| `mode` | `report` (never fail on severity) or `enforce` (fail on threshold / required scanners) |
| `categories` | Enabled categories: `code`, `dependencies`, `secrets`, `dockerfile`, `infrastructure`, `image`, `runtime` |
| `block_severity` | Minimum severity that blocks in enforce mode (`critical`, `high`, `medium`, `low`) |
| `required_scanners` | Scanner names that must complete successfully in enforce mode. Leave empty to require the scanners selected for the detected stack automatically. |
| `scanner_timeout_seconds` | Per-scanner timeout |
| `allow_incomplete_required` | If `true`, incomplete required scanners do not fail enforce mode |
| `exceptions` | Temporary suppressions |

## Exceptions

Each exception **must** include a `justification` and should include `expires_on` (`YYYY-MM-DD`). Expired exceptions stop suppressing findings.

Matching rules:

- Every filter present on the exception (`tool`, `rule_id`, `finding_id`, `path`, `package`) must match the finding.
- If the exception specifies `package` or `path`, the finding must also have that field set. A finding **without** `package` / `path` does **not** match a package/path filter (this avoids hiding unrelated findings).
- A rule with no filters matches no findings. `path` is a case-insensitive substring after path separator normalization. `package` is a case-insensitive exact match.

```yaml
exceptions:
  - tool: hadolint
    rule_id: DL3008
    justification: tracked remediation in ticket 123
    expires_on: "2026-12-31"
```

See the [report policy](../examples/policies/report.yml) and [enforcement policy](../examples/policies/enforce.yml) for complete examples.

When `mode: enforce` and `required_scanners` is empty, the toolkit derives the required set from detected components. For example, an npm Angular project requires Semgrep, Gitleaks, Trivy, and npm-audit; a Yarn project uses Trivy instead of npm-audit; and a Power BI DAX project requires Gitleaks and the built-in DAX safety checks.
