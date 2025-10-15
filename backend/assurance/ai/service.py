"""Orchestrates AI troubleshooting: gather evidence → retrieve history → reason → validate.

The post-processing step is where AI output is constrained by deterministic policy:

* evidence ids the model cites must exist in the evidence index (others are removed and
  reported as warnings);
* runbook actions must reference the approved catalogue and pass parameter validation to
  be marked ``executable``;
* free-form PowerShell is classified by the policy engine and is never executable.
"""

from __future__ import annotations

import uuid

from ..errors import NotFound, PolicyViolation, UpstreamError
from ..knowledge import KnowledgeBase, KnowledgeQuery
from ..logs import get_logger
from ..models import (
    ActionType,
    BaselineRole,
    ComparisonReport,
    ReadinessReport,
    RecommendedAction,
    RootCause,
    TroubleshootingResult,
)
from ..remediation.policy import assess_command, validate_runbook_request
from ..storage import Kinds, Repository
from .base import Reasoner
from .context import TroubleshootingContext, build_evidence
from .local import LocalReasoner
from .schema import AnalysisDraft

log = get_logger(__name__)


class TroubleshootingService:
    def __init__(self, repo: Repository, kb: KnowledgeBase, reasoner: Reasoner, top_k: int = 5):
        self.repo = repo
        self.kb = kb
        self.reasoner = reasoner
        self.fallback = LocalReasoner()
        self.top_k = top_k

    def build_context(self, server_id: str, question: str | None) -> TroubleshootingContext:
        server = self.repo.get_server(server_id)
        if server is None:
            raise NotFound(f"Server {server_id} not found")
        source = self.repo.get_baseline(server_id, BaselineRole.SOURCE)
        target = self.repo.get_baseline(server_id, BaselineRole.TARGET)
        if source is None and target is None:
            raise NotFound(f"No baselines collected for {server_id}")
        comparison = self.repo.latest_record(Kinds.COMPARISON, ComparisonReport, server_id)
        readiness = self.repo.latest_record(Kinds.READINESS, ReadinessReport, server_id)
        ctx = TroubleshootingContext(
            server_id=server_id,
            hostname=server.hostname,
            os_caption=(target or source).os.caption,
            question=question,
            source=source,
            target=target,
            readiness=readiness,
            comparison=comparison,
            knowledge=[],
        )
        query_text = " ".join(
            [question or ""]
            + [f.title for f in (comparison.findings if comparison else [])]
            + [e.message[:160] for e in (target.event_logs[:15] if target else [])]
        )
        try:
            ctx.knowledge = self.kb.retrieve(
                KnowledgeQuery(text=query_text, event_ids=ctx.target_event_ids, finding_rules=ctx.finding_rules, os_family=ctx.os_caption),
                top_k=self.top_k,
            )
        except UpstreamError as exc:
            log.warning("knowledge_retrieval_failed", extra={"server_id": server_id, "error": exc.message})
        ctx.evidence = build_evidence(ctx)
        return ctx

    def run(self, server_id: str, question: str | None = None) -> TroubleshootingResult:
        ctx = self.build_context(server_id, question)
        warnings: list[str] = []
        provider = self.reasoner.name
        try:
            draft = self.reasoner.analyse(ctx)
        except UpstreamError as exc:
            if self.reasoner is self.fallback:
                raise
            log.warning("reasoner_fallback", extra={"server_id": server_id, "error": exc.message})
            warnings.append(f"{self.reasoner.name} unavailable ({exc.message}); used the offline heuristic reasoner.")
            draft = self.fallback.analyse(ctx)
            provider = self.fallback.name

        result = self._post_process(server_id, ctx, draft, provider, warnings)
        self.repo.put_record(Kinds.TROUBLESHOOTING, result.id, result, server_id)
        log.info("troubleshooting_complete", extra={"server_id": server_id, "provider": provider, "root_causes": len(result.root_causes), "actions": len(result.actions)})
        return result

    def _post_process(self, server_id: str, ctx: TroubleshootingContext, draft: AnalysisDraft, provider: str, warnings: list[str]) -> TroubleshootingResult:
        known = set(ctx.evidence)
        known_incidents = {h.incident_id for h in ctx.knowledge}
        root_causes = []
        for rc in draft.root_causes:
            refs = [r for r in rc.evidence_refs if r in known]
            dropped = [r for r in rc.evidence_refs if r not in known]
            if dropped:
                warnings.append(f"Removed {len(dropped)} uncited evidence reference(s) from '{rc.title}': {', '.join(dropped[:5])}")
            confidence = max(0.0, min(1.0, float(rc.confidence)))
            if not refs:
                confidence = min(confidence, 0.3)
                warnings.append(f"'{rc.title}' has no verifiable evidence; confidence capped at 30%.")
            root_causes.append(
                RootCause(
                    title=rc.title,
                    explanation=rc.explanation,
                    confidence=round(confidence, 2),
                    evidence_refs=refs,
                    related_incident_ids=[i for i in rc.related_incident_ids if i in known_incidents],
                )
            )
        root_causes.sort(key=lambda r: r.confidence, reverse=True)

        actions = []
        for a in draft.actions:
            try:
                action_type = ActionType(a.type)
            except ValueError:
                action_type = ActionType.MANUAL
            params = {p.name: p.value for p in a.parameters}
            action = RecommendedAction(
                title=a.title,
                type=action_type,
                rationale=a.rationale,
                runbook_id=a.runbook_id,
                parameters=params,
                command=a.command,
                risk=a.risk if a.risk in {"low", "medium", "high"} else "medium",
            )
            if action_type == ActionType.RUNBOOK:
                try:
                    validate_runbook_request(a.runbook_id or "", params)
                    action.executable = True
                    action.policy_notes.append("Approved runbook; parameters pass policy. Requires human approval before execution.")
                except PolicyViolation as exc:
                    action.executable = False
                    action.policy_notes.append(f"Not executable: {exc.message}")
            elif action_type == ActionType.POWERSHELL and a.command:
                verdict = assess_command(a.command)
                action.policy_notes.append(f"Policy classification: {verdict.classification}")
                action.policy_notes.extend(verdict.reasons)
                action.policy_notes.append("Suggested command only; it is never executed automatically. Promote it to a catalogued runbook to execute it.")
                if verdict.classification == "forbidden":
                    action.command = None
                    action.policy_notes.append("Command withheld because it matches a forbidden pattern.")
            actions.append(action)

        return TroubleshootingResult(
            id=f"ts-{uuid.uuid4().hex[:12]}",
            server_id=server_id,
            provider=provider,
            question=ctx.question,
            summary=draft.summary,
            root_causes=root_causes,
            actions=actions,
            related_incidents=[h.to_dict() for h in ctx.knowledge],
            evidence_index=ctx.evidence,
            warnings=warnings,
        )


def build_reasoner(settings) -> Reasoner:
    if settings.ai_provider == "bedrock":
        from .bedrock import BedrockReasoner

        return BedrockReasoner(
            settings.bedrock_model_id,
            settings.aws_region,
            effort=settings.bedrock_effort,
            max_tokens=settings.bedrock_max_tokens,
            fallback_model_id=settings.bedrock_fallback_model_id,
        )
    return LocalReasoner()
