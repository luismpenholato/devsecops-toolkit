# Dashboard

`scan` writes `dashboard.html`, `report.json`, `report.sarif` and `summary.md`. The dashboard is a static artifact: download it and open it in a browser. No Node, no local server, no CDN.

## View a single run

```bash
devsecops-toolkit scan --path ./app --output ./reports --project-id orders-api --branch main
```

Open `reports/dashboard.html` in a browser. Use `--no-dashboard` with `scan` or `scan-image` when only JSON and Markdown are needed.

## Compare runs

Store one `report.json` per run, for example `history/orders-api/run-1/report.json` and `history/orders-api/run-2/report.json`. The command writes `panel/dashboard.html`.

```bash
devsecops-toolkit dashboard --input ./history --output ./panel
```

`--input` may be a single `report.json` or a directory tree containing many reports. Use stable `--project-id` / `--branch` values; temporary agent paths are not used as history keys.

## Explore findings and coverage

- Filter by severity, scanner, category, and free-text search
- Review severity, coverage, suppression, and historical trend charts without a server or CDN
- Inspect title, rule/advisory, location pairs, package/version, remediation
- Review incomplete scanners and reasons
- For the selected run, review findings added, removed, or unchanged since the preceding run on the same project and branch. Comparison requires a known branch, complete coverage in both runs, and matching scanner names, versions, and policy. With only one run, the dashboard has no baseline.
