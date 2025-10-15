"""Historical knowledge retrieval.

The knowledge base holds migration incidents with confirmed root causes and resolutions.
Retrieval returns *hits* the troubleshooting layer cites as evidence. Only resolved
incidents are retrievable; incidents verified by an engineer (a resolution that actually
fixed the problem) are ranked higher, which is how recommendations improve over time.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from ..models import Incident


@dataclass
class KnowledgeQuery:
    text: str
    event_ids: list[int] = field(default_factory=list)
    finding_rules: list[str] = field(default_factory=list)
    os_family: str | None = None


@dataclass
class KnowledgeHit:
    incident_id: str
    title: str
    score: float
    content: str
    root_cause: str | None = None
    resolution: str | None = None
    runbook_ids: list[str] = field(default_factory=list)
    verified: bool = False
    matched_on: list[str] = field(default_factory=list)
    source: str = "local"

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def incident_document(incident: Incident) -> str:
    """Text representation used for embedding (Bedrock KB) and for display."""
    lines = [
        f"Incident {incident.id}: {incident.title}",
        f"OS: {incident.os_family or 'Windows Server'}",
        "Symptoms: " + "; ".join(incident.symptoms),
        "Event IDs: " + ", ".join(str(e) for e in incident.event_ids),
        "Findings: " + ", ".join(incident.finding_rules),
        f"Root cause: {incident.root_cause or 'unknown'}",
        f"Resolution: {incident.resolution or 'unknown'}",
        "Runbooks: " + ", ".join(incident.runbook_ids),
        f"Verified resolution: {'yes' if incident.verified else 'no'}; occurrences: {incident.occurrences}",
    ]
    return "\n".join(lines)


class KnowledgeBase(ABC):
    name = "abstract"

    @abstractmethod
    def retrieve(self, query: KnowledgeQuery, top_k: int = 5) -> list[KnowledgeHit]: ...

    @abstractmethod
    def publish(self, incident: Incident) -> None:
        """Make a resolved incident retrievable."""
