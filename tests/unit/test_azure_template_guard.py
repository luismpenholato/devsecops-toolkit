import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _azure_checkout_guard(text: str) -> list[str]:
    errors: list[str] = []
    has_none = bool(re.search(r"(?m)^\s*-\s*checkout:\s*none\s*$", text))
    has_other = bool(re.search(r"(?m)^\s*-\s*checkout:\s*(?!none\b)\S+", text))
    if has_none and has_other:
        errors.append("checkout: none combined with other checkouts")
    if has_none:
        errors.append("checkout: none present")
    return errors


def test_template_has_no_checkout_none():
    text = (ROOT / "azure-pipelines/templates/scan-repositories.yml").read_text(encoding="utf-8")
    assert "checkout: none" not in text
    assert _azure_checkout_guard(text) == []


def test_guard_detects_invalid_combination():
    bad = "- checkout: none\n- checkout: toolkit\n"
    assert _azure_checkout_guard(bad)


def test_template_publishes_only_report_json_and_summary():
    """Fail if Azure publish target drifts back to the raw output directory."""
    text = (ROOT / "azure-pipelines/templates/scan-repositories.yml").read_text(encoding="utf-8")
    assert 'cp "$REPORT" "$PUBLISH_PATH/report.json"' in text
    assert 'cp "$SUMMARY" "$PUBLISH_PATH/summary.md"' in text
    assert 'cp "$DASHBOARD" "$PUBLISH_PATH/dashboard.html"' in text
    assert "targetPath: $(publishPath)" in text
    assert "Publishable artifacts: report.json, summary.md, dashboard.html" in text
    assert "diagnostics/ (if present under OUT_PATH) are not copied to the published artifact" in text
    # Publishing the scan output folder would include diagnostics/ when keepScannerOutputs=true.
    assert "targetPath: $(Build.ArtifactStagingDirectory)/${{ target.id }}" not in text


def test_validate_yaml_examples_script_passes():
    script = ROOT / "scripts" / "validate_yaml_examples.py"
    completed = subprocess.run([sys.executable, str(script)], check=False, capture_output=True, text=True)
    assert completed.returncode == 0, completed.stdout + completed.stderr
