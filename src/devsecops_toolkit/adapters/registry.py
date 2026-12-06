from __future__ import annotations

from devsecops_toolkit.adapters.bandit import BanditAdapter
from devsecops_toolkit.adapters.base import ScannerAdapter
from devsecops_toolkit.adapters.checkov import CheckovAdapter
from devsecops_toolkit.adapters.dax_safety import DaxSafetyAdapter
from devsecops_toolkit.adapters.gitleaks import GitleaksAdapter
from devsecops_toolkit.adapters.hadolint import HadolintAdapter
from devsecops_toolkit.adapters.npm_audit import NpmAuditAdapter
from devsecops_toolkit.adapters.nuget_audit import NugetAuditAdapter
from devsecops_toolkit.adapters.pip_audit import PipAuditAdapter
from devsecops_toolkit.adapters.semgrep import SemgrepAdapter
from devsecops_toolkit.adapters.trivy_fs import TrivyFsAdapter
from devsecops_toolkit.adapters.trivy_image import TrivyImageAdapter
from devsecops_toolkit.adapters.zap_import import ZapImportAdapter


def all_adapters() -> list[ScannerAdapter]:
    return [
        SemgrepAdapter(),
        DaxSafetyAdapter(),
        BanditAdapter(),
        NugetAuditAdapter(),
        NpmAuditAdapter(),
        PipAuditAdapter(),
        TrivyFsAdapter(),
        GitleaksAdapter(),
        HadolintAdapter(),
        CheckovAdapter(),
        TrivyImageAdapter(),
        ZapImportAdapter(),
    ]


def get_adapter(name: str) -> ScannerAdapter | None:
    for adapter in all_adapters():
        if adapter.name == name:
            return adapter
    return None
