# DefectDojo integration

The toolkit supports offline export and online sync against **DefectDojo Open Source** using the **Generic Findings Import** parser and API v2.

## Offline export

```bash
devsecops-toolkit defectdojo export --report ./reports/report.json --output ./dojo.json
```

The output contains a scan type and a findings array in the Generic Findings Import format.

## Online sync

1. Copy [`examples/defectdojo/dojo.example.yml`](../../examples/defectdojo/dojo.example.yml) to `dojo.yml`.
2. Set `base_url`, `product_id`, and `engagement_id` for the destination. Set `project_id` and `branch` to match the report.
3. Export a secret as `DEFECTDOJO_API_TOKEN` (never commit the token).
4. Run:

```bash
devsecops-toolkit defectdojo sync --report ./reports/report.json --config ./dojo.yml
```

- First run (no `test_id`): `import-scan` creates a Test and returns its ID.
- Later runs: set `test_id` so `reimport-scan` updates the same Test.
- Keep separate Product/Engagement/Test (or at least separate Tests) for API vs frontend and for different branches so they do not overwrite each other.
- `close_old_findings` defaults to `false`. Enabling it requires a pinned test_id, project_id, branch and previous_report (relative to the config, from the last successful sync to that Test). Both reports must have complete matching coverage and policy.

## Mapping

| Source | DefectDojo destination |
| --- | --- |
| `product_id` and `engagement_id` in the sync configuration | Product and Engagement for the initial import |
| `test_id` in the sync configuration | Existing Test for reimport. The configuration must also specify the report's project ID and branch. |
| `target.projectId` | `service` field |
| Finding fingerprint, project, branch, rule, and location metadata | Inputs to the stable `unique_id_from_tool` |
| `target.commit` | Scan description |

## Try the integration locally

Use a running DefectDojo Open Source instance. For a disposable instance, follow the [installation instructions in the DefectDojo repository](https://github.com/DefectDojo/django-DefectDojo) in a separate directory. Create a Product, an Engagement, and an API token. Enter their IDs and the instance URL in your local `dojo.yml`.

From the toolkit checkout, set `DEFECTDOJO_API_TOKEN` in the environment. With `project_id: orders-api`, `branch: main`, and `close_old_findings: false`, run the synthetic demo against your disposable Engagement:

```powershell
python .\scripts\demo_local.py --output .\demo-output --dojo-config .\dojo.yml
```

The demo imports findings and reimports the same report. Check the Test ID and finding count in the command output.

## CI configuration

- The [GitHub Actions example](../../examples/github-actions/consumer-scan.yml) reads `.devsecops/dojo.yml` from the application checkout. Set the `ENABLE_DEFECTDOJO_SYNC` repository variable to `true` and provide the `DEFECTDOJO_API_TOKEN` secret. The sync step runs on manual dispatch from the default branch.
- The [Azure Pipelines template](../../azure-pipelines/templates/scan-repositories.yml) reads the configuration from the pipeline repository. Set `syncDefectDojo` and supply `dojoConfigPath` for each target that uses a distinct Test. Store the token as a secret variable.
