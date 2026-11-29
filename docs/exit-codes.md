# Scan exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | Run completed according to the active policy |
| `1` | Valid run, but the policy blocked the result (enforce mode) |
| `2` | Configuration or operational failure that prevented a trustworthy conclusion |

These codes apply to `scan` and `scan-image`. Read `coverageStats` and `runs` in `report.json` for scanner coverage and individual outcomes.

## Precedence

When more than one condition applies:

1. **Exit `2`** — any scanner execution error (timeout, invalid JSON, adapter crash), or invalid CLI/policy input.
2. **Exit `1`** — enforce mode with findings at/above `block_severity`, or a required scanner incomplete (unless `allow_incomplete_required: true`).
3. **Exit `0`** — otherwise.

Missing tools are reported as `prerequisite_missing`, not as “zero vulnerabilities”. In `report` mode that alone does not force exit `1`; in `enforce` mode a **required** incomplete scanner fails the policy.
