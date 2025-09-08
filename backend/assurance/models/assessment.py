"""Results produced by the deterministic engines and the AI troubleshooting layer."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Severity(str, Enum):
    BLOCKER = "blocker"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER = [Severity.BLOCKER, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class Category(str, Enum):
    OPERATING_SYSTEM = "operating_system"
    STORAGE = "storage"
    IDENTITY = "identity"
    DNS = "dns"
    NETWORK = "network"
    SERVICES = "services"
    SCHEDULED_TASKS = "scheduled_tasks"
    APPLICATIONS = "applications"
    SECURITY = "security"
    PERFORMANCE = "performance"
    LICENSING = "licensing"
    ARCHITECTURE = "architecture"
    EVENT_LOGS = "event_logs"


class Evidence(BaseModel):
    """A pointer to a concrete fact in a baseline that supports a finding."""

    ref: str  # stable id, e.g. "services.W3SVC" — the AI layer cites these
    source: str  # "source" | "target" | "comparison"
    path: str  # dotted path in the baseline
    observed: Any = None
    expected: Any = None


class Finding(BaseModel):
    rule_id: str
    category: Category
    severity: Severity
    title: str
    detail: str
    recommendation: str
    evidence: list[Evidence] = Field(default_factory=list)
    score_impact: int = 0
    runbook_ids: list[str] = Field(default_factory=list)


class ReadinessClass(str, Enum):
    READY = "ready"
    READY_WITH_REMEDIATION = "ready_with_remediation"
    AT_RISK = "at_risk"
    BLOCKED = "blocked"


class ScoreLine(BaseModel):
    rule_id: str
    title: str
    points: int


class Dependency(BaseModel):
    remote: str
    port: int
    process: str | None = None
    kind: str  # identity | database | file | web | messaging | other
    hostname: str | None = None


class ReadinessReport(BaseModel):
    server_id: str
    assessed_at: datetime = Field(default_factory=utcnow)
    score: int
    classification: ReadinessClass
    summary: str
    findings: list[Finding]
    score_breakdown: list[ScoreLine]
    dependencies: list[Dependency]
    counts: dict[str, int]
    engine_version: str


class HealthStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    FAILED = "failed"


class DiffKind(str, Enum):
    MISSING = "missing"
    ADDED = "added"
    CHANGED = "changed"
    REGRESSED = "regressed"


class ConfigDiff(BaseModel):
    category: Category
    item: str
    kind: DiffKind
    source_value: Any = None
    target_value: Any = None
    expected: bool = False  # e.g. IP address change after migration
    note: str | None = None


class ComparisonReport(BaseModel):
    server_id: str
    compared_at: datetime = Field(default_factory=utcnow)
    source_collected_at: datetime
    target_collected_at: datetime
    status: HealthStatus
    summary: str
    findings: list[Finding]
    diffs: list[ConfigDiff]
    checks: dict[str, str]  # check name -> pass | warn | fail
    engine_version: str


# --- AI troubleshooting -------------------------------------------------------


class RootCause(BaseModel):
    title: str
    explanation: str
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_refs: list[str] = Field(default_factory=list)
    related_incident_ids: list[str] = Field(default_factory=list)


class ActionType(str, Enum):
    RUNBOOK = "runbook"  # an approved, catalogued SSM runbook
    POWERSHELL = "powershell"  # suggested command, NOT executable until it is a runbook
    AWS_CONFIG = "aws_config"
    MANUAL = "manual"


class RecommendedAction(BaseModel):
    title: str
    type: ActionType
    rationale: str
    runbook_id: str | None = None
    parameters: dict[str, str] = Field(default_factory=dict)
    command: str | None = None
    risk: str = "low"
    executable: bool = False  # set by policy validation, never by the model
    policy_notes: list[str] = Field(default_factory=list)


class TroubleshootingResult(BaseModel):
    id: str
    server_id: str
    created_at: datetime = Field(default_factory=utcnow)
    provider: str  # local-heuristic | bedrock:<model>
    question: str | None = None
    summary: str
    root_causes: list[RootCause]
    actions: list[RecommendedAction]
    related_incidents: list[dict[str, Any]] = Field(default_factory=list)
    evidence_index: dict[str, str] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
