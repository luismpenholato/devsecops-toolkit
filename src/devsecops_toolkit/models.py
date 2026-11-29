from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"

    @classmethod
    def from_str(cls, value: str | None) -> Severity:
        """Map scanner severity strings and numeric codes into the toolkit model.

        Numeric codes follow OWASP ZAP riskcode: 0=info, 1=low, 2=medium, 3=high.
        Values like ``Medium (High)`` use the leading token as severity; text in
        parentheses (often confidence) is ignored for severity ranking.
        """
        if value is None:
            return cls.UNKNOWN
        raw = str(value).strip().lower()
        if not raw:
            return cls.UNKNOWN
        if raw.isdigit():
            return {
                "0": cls.INFO,
                "1": cls.LOW,
                "2": cls.MEDIUM,
                "3": cls.HIGH,
            }.get(raw, cls.UNKNOWN)
        # "medium (high)" → severity=medium; parenthetical confidence stays unused here
        token = raw.split("(", 1)[0].strip().split()[0] if raw else ""
        mapping = {
            "critical": cls.CRITICAL,
            "high": cls.HIGH,
            "medium": cls.MEDIUM,
            "moderate": cls.MEDIUM,
            "low": cls.LOW,
            "info": cls.INFO,
            "informational": cls.INFO,
            "warning": cls.MEDIUM,
            "error": cls.HIGH,
            "note": cls.INFO,
        }
        return mapping.get(token) or mapping.get(raw, cls.UNKNOWN)


SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
    Severity.UNKNOWN: 2,
}


class RunStatus(str, Enum):
    COMPLETED_CLEAN = "completed_clean"
    COMPLETED_WITH_FINDINGS = "completed_with_findings"
    NOT_APPLICABLE = "not_applicable"
    SKIPPED_BY_CONFIG = "skipped_by_config"
    PREREQUISITE_MISSING = "prerequisite_missing"
    ERROR = "error"


class Category(str, Enum):
    CODE = "code"
    DEPENDENCIES = "dependencies"
    SECRETS = "secrets"
    DOCKERFILE = "dockerfile"
    INFRASTRUCTURE = "infrastructure"
    IMAGE = "image"
    RUNTIME = "runtime"


@dataclass
class DetectionEvidence:
    kind: str
    path: str
    detail: str | None = None


@dataclass
class Component:
    id: str
    name: str
    path: str
    technology: str
    ecosystem: str
    evidence: list[DetectionEvidence] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    tool: str
    category: str
    severity: Severity
    rule_id: str
    title: str
    component: str | None = None
    path: str | None = None
    line: int | None = None
    package: str | None = None
    installed_version: str | None = None
    fixed_version: str | None = None
    message: str | None = None
    remediation: str | None = None
    fingerprint: str | None = None
    suppressed: bool = False
    suppression_reason: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class ScannerRun:
    scanner: str
    category: Category
    status: RunStatus
    version: str | None = None
    findings: list[Finding] = field(default_factory=list)
    message: str | None = None
    duration_ms: int | None = None
    raw_report_path: str | None = None
    component_ids: list[str] = field(default_factory=list)
    # Additive: per-component outcomes for multi-target adapters (e.g. NuGet monorepo).
    component_results: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "scanner": self.scanner,
            "category": self.category.value,
            "status": self.status.value,
            "version": self.version,
            "findings": [f.to_dict() for f in self.findings],
            "message": self.message,
            "duration_ms": self.duration_ms,
            "raw_report_path": self.raw_report_path,
            "component_ids": self.component_ids,
            "componentResults": self.component_results,
        }


@dataclass
class ExceptionRule:
    rule_id: str | None = None
    finding_id: str | None = None
    tool: str | None = None
    path: str | None = None
    package: str | None = None
    justification: str = ""
    expires_on: str | None = None  # YYYY-MM-DD


@dataclass
class Policy:
    version: int
    mode: str  # report | enforce
    categories: list[str]
    block_severity: Severity
    required_scanners: list[str]
    exceptions: list[ExceptionRule] = field(default_factory=list)
    scanner_timeout_seconds: int = 300
    allow_incomplete_required: bool = False
    source_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "mode": self.mode,
            "categories": self.categories,
            "block_severity": self.block_severity.value,
            "required_scanners": self.required_scanners,
            "exceptions": [asdict(e) for e in self.exceptions],
            "scanner_timeout_seconds": self.scanner_timeout_seconds,
            "allow_incomplete_required": self.allow_incomplete_required,
            "source_path": self.source_path,
        }
