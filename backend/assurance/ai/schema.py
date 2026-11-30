"""The structured output contract for AI reasoning.

Kept deliberately flat and free of numeric constraints and free-form maps so it works with
structured outputs; ranges are enforced after parsing.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class DraftParameter(BaseModel):
    name: str
    value: str


class DraftRootCause(BaseModel):
    title: str = Field(description="Short name of the probable root cause")
    explanation: str = Field(description="Why the evidence points to this cause")
    confidence: float = Field(description="0.0-1.0, calibrated: 0.8+ only with direct evidence and a matching verified incident")
    evidence_refs: list[str] = Field(description="Evidence ids from the provided index, e.g. F:VAL-SVC-001, EVT:Service Control Manager:7000, KB:INC-1001")
    related_incident_ids: list[str]


class DraftAction(BaseModel):
    title: str
    type: str = Field(description="runbook | powershell | aws_config | manual")
    rationale: str
    runbook_id: str | None = Field(default=None, description="Only an id from the runbook catalogue")
    parameters: list[DraftParameter] = Field(default_factory=list)
    command: str | None = Field(default=None, description="For powershell: a read-only diagnostic or the exact change; for aws_config: the AWS CLI command or console change")
    risk: str = Field(description="low | medium | high")


class AnalysisDraft(BaseModel):
    summary: str
    root_causes: list[DraftRootCause]
    actions: list[DraftAction]
