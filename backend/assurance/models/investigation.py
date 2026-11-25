"""Agentic investigation records: the full trace of what the agent looked at and concluded."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from .assessment import RootCause, utcnow


class InvestigationStatus(str, Enum):
    RUNNING = "running"
    COMPLETED = "completed"
    BUDGET_EXHAUSTED = "budget_exhausted"
    FAILED = "failed"


class InvestigationStep(BaseModel):
    id: str  # "S3" – cited by the agent's conclusion
    turn: int
    tool: str
    input: dict[str, Any] = Field(default_factory=dict)
    reasoning: str | None = None  # visible text the model wrote before the call
    summary: str  # one line for the timeline
    output: str  # what the model saw (truncated)
    is_error: bool = False
    started_at: datetime = Field(default_factory=utcnow)
    duration_ms: int = 0


class ProposedRemediation(BaseModel):
    step_id: str
    runbook_id: str
    parameters: dict[str, str] = Field(default_factory=dict)
    rationale: str
    addresses: str | None = None
    executable: bool = False
    policy_notes: list[str] = Field(default_factory=list)


class InvestigationConclusion(BaseModel):
    summary: str
    root_causes: list[RootCause]
    next_checks: list[str] = Field(default_factory=list)


class InvestigationBudget(BaseModel):
    max_turns: int
    max_diagnostics: int
    max_seconds: int
    turns: int = 0
    diagnostics: int = 0


class Investigation(BaseModel):
    id: str
    server_id: str
    question: str | None = None
    requested_by: str
    provider: str
    status: InvestigationStatus = InvestigationStatus.RUNNING
    created_at: datetime = Field(default_factory=utcnow)
    finished_at: datetime | None = None
    budget: InvestigationBudget
    steps: list[InvestigationStep] = Field(default_factory=list)
    proposals: list[ProposedRemediation] = Field(default_factory=list)
    conclusion: InvestigationConclusion | None = None
    warnings: list[str] = Field(default_factory=list)
    usage: dict[str, int] = Field(default_factory=lambda: {"input_tokens": 0, "output_tokens": 0})
    error: str | None = None
