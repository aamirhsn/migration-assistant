"""Server inventory, remediation and knowledge-base records."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from .assessment import utcnow


class MigrationStage(str, Enum):
    DISCOVERED = "discovered"
    ASSESSED = "assessed"
    REPLICATING = "replicating"
    CUTOVER = "cutover"
    VALIDATED = "validated"
    REMEDIATION = "remediation"


class ServerRecord(BaseModel):
    """The inventory row for one server across its migration lifecycle."""

    server_id: str
    hostname: str
    environment: str | None = None
    application: str | None = None
    wave: str | None = None
    owner: str | None = None
    os_caption: str | None = None
    stage: MigrationStage = MigrationStage.DISCOVERED
    target_instance_id: str | None = None
    mgn_source_server_id: str | None = None
    readiness_score: int | None = None
    readiness_class: str | None = None
    health_status: str | None = None
    open_findings: int = 0
    updated_at: datetime = Field(default_factory=utcnow)
    tags: dict[str, str] = Field(default_factory=dict)


class RemediationStatus(str, Enum):
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTING = "executing"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class AuditEvent(BaseModel):
    at: datetime = Field(default_factory=utcnow)
    actor: str
    action: str
    detail: str | None = None


class RemediationRequest(BaseModel):
    id: str
    server_id: str
    runbook_id: str
    parameters: dict[str, str] = Field(default_factory=dict)
    reason: str
    requested_by: str
    source_troubleshooting_id: str | None = None
    status: RemediationStatus = RemediationStatus.PENDING_APPROVAL
    created_at: datetime = Field(default_factory=utcnow)
    approved_by: str | None = None
    command_id: str | None = None  # SSM command id
    output: str | None = None
    validation: dict[str, Any] | None = None
    audit: list[AuditEvent] = Field(default_factory=list)


class IncidentStatus(str, Enum):
    OPEN = "open"
    RESOLVED = "resolved"


class Incident(BaseModel):
    """A historical migration incident. Verified incidents feed the knowledge base."""

    id: str
    title: str
    server_id: str | None = None
    os_family: str | None = None
    symptoms: list[str] = Field(default_factory=list)
    event_ids: list[int] = Field(default_factory=list)
    finding_rules: list[str] = Field(default_factory=list)
    root_cause: str | None = None
    resolution: str | None = None
    runbook_ids: list[str] = Field(default_factory=list)
    status: IncidentStatus = IncidentStatus.RESOLVED
    verified: bool = False
    occurrences: int = 1
    created_at: datetime = Field(default_factory=utcnow)
    resolved_at: datetime | None = None
    tags: list[str] = Field(default_factory=list)
