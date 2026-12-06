from pathlib import Path

from devsecops_toolkit.adapters.base import AdapterContext
from devsecops_toolkit.adapters.dax_safety import DaxSafetyAdapter
from devsecops_toolkit.models import Policy, Severity


def test_dax_safety_detects_dynamic_filter_expression(tmp_path: Path):
    dax = tmp_path / "report.dax"
    dax.write_text('EVALUATE FILTER(Sales, Sales[Region] = "' + '" & SelectedValue(Region[Name]))\n', encoding="utf-8")
    component = type("ComponentStub", (), {"technology": "powerbi-dax", "id": "powerbi", "path": "."})()
    policy = Policy(1, "report", ["code"], Severity.HIGH, [])
    run = DaxSafetyAdapter().run(
        AdapterContext(tmp_path, tmp_path / "out", [component], policy, 30)
    )
    assert run.status.value == "completed_with_findings"
    assert run.findings[0].rule_id == "dax.dynamic-query-construction"


def test_dax_safety_ignores_static_concatenation(tmp_path: Path):
    (tmp_path / "report.dax").write_text('Label = "Sales: " & [Total Sales]\n', encoding="utf-8")
    component = type("ComponentStub", (), {"technology": "powerbi-dax", "id": "powerbi", "path": "."})()
    policy = Policy(1, "report", ["code"], Severity.HIGH, [])
    run = DaxSafetyAdapter().run(AdapterContext(tmp_path, tmp_path / "out", [component], policy, 30))
    assert run.status.value == "completed_clean"
