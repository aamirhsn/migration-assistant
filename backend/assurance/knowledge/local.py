"""Local knowledge base: hybrid structured + lexical ranking over stored incidents.

Score = event-id overlap (strong signal) + finding-rule overlap + TF-IDF cosine on text,
boosted for verified resolutions and recurring incidents. Good enough to demonstrate the
retrieval behaviour offline; Bedrock Knowledge Bases replaces it in AWS mode.
"""

from __future__ import annotations

import math
import re
from collections import Counter

from ..models import Incident, IncidentStatus
from ..storage import Kinds, Repository
from .base import KnowledgeBase, KnowledgeHit, KnowledgeQuery, incident_document

_TOKEN = re.compile(r"[a-z0-9][a-z0-9_\-]{2,}")
_STOP = {"the", "and", "for", "with", "not", "was", "are", "after", "from", "this", "that", "server", "windows", "migration", "migrated"}


def _tokens(text: str) -> list[str]:
    return [t for t in _TOKEN.findall(text.lower()) if t not in _STOP]


class LocalKnowledgeBase(KnowledgeBase):
    name = "local"

    def __init__(self, repo: Repository):
        self.repo = repo

    def _incidents(self) -> list[Incident]:
        return [i for i in self.repo.list_records(Kinds.INCIDENT, Incident) if i.status == IncidentStatus.RESOLVED]

    def retrieve(self, query: KnowledgeQuery, top_k: int = 5) -> list[KnowledgeHit]:
        incidents = self._incidents()
        if not incidents:
            return []
        docs = {i.id: Counter(_tokens(incident_document(i))) for i in incidents}
        df: Counter = Counter()
        for counts in docs.values():
            df.update(counts.keys())
        n = len(docs)

        def vec(counts: Counter) -> dict[str, float]:
            return {t: c * math.log((n + 1) / (df.get(t, 0) + 1) + 1) for t, c in counts.items()}

        q = vec(Counter(_tokens(query.text)))
        qn = math.sqrt(sum(v * v for v in q.values())) or 1.0
        q_events = set(query.event_ids)
        q_rules = set(query.finding_rules)

        hits: list[KnowledgeHit] = []
        for inc in incidents:
            d = vec(docs[inc.id])
            dn = math.sqrt(sum(v * v for v in d.values())) or 1.0
            cosine = sum(q.get(t, 0) * w for t, w in d.items()) / (qn * dn)
            matched: list[str] = []
            ev = q_events & set(inc.event_ids)
            ru = q_rules & set(inc.finding_rules)
            if ev:
                matched.append("event_ids:" + ",".join(map(str, sorted(ev))))
            if ru:
                matched.append("findings:" + ",".join(sorted(ru)))
            if cosine > 0.05:
                matched.append(f"text:{cosine:.2f}")
            score = 0.45 * (len(ev) / max(len(inc.event_ids), 1)) + 0.35 * (len(ru) / max(len(inc.finding_rules), 1)) + 0.4 * cosine
            if inc.verified:
                score *= 1.15
            score *= 1 + min(inc.occurrences, 10) * 0.02
            if score < 0.12 or not matched:
                continue
            hits.append(
                KnowledgeHit(
                    incident_id=inc.id,
                    title=inc.title,
                    score=round(min(score, 1.0), 3),
                    content=incident_document(inc),
                    root_cause=inc.root_cause,
                    resolution=inc.resolution,
                    runbook_ids=list(inc.runbook_ids),
                    verified=inc.verified,
                    matched_on=matched,
                )
            )
        hits.sort(key=lambda h: h.score, reverse=True)
        return hits[:top_k]

    def publish(self, incident: Incident) -> None:
        # The repository is the index in local mode.
        return None
