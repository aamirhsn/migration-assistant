"""Application services and dependency wiring.

``Platform`` is the single entry point used by the FastAPI app, the Lambda handlers and the
demo seeder, so behaviour is identical regardless of how it is invoked.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from .ai import TroubleshootingService, build_reasoner
from .config import Settings, get_settings
from .engine import assess, compare
from .errors import NotFound, ValidationFailed
from .knowledge import build_knowledge_base
from .logs import get_logger
from .models import (
    BaselineRole,
    ComparisonReport,
    Incident,
    IncidentStatus,
    MigrationStage,
    ReadinessReport,
    RemediationRequest,
    RemediationStatus,
    ServerBaseline,
    ServerRecord,
    TroubleshootingResult,
)
from .remediation import RemediationService, build_executor
from .storage import Kinds, build_repository

log = get_logger(__name__)


def server_id_for(hostname: str) -> str:
    return hostname.strip().lower()


class Platform:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or get_settings()
        self.repo = build_repository(self.settings)
        self.kb = build_knowledge_base(self.settings, self.repo)
        self.troubleshooter = TroubleshootingService(self.repo, self.kb, build_reasoner(self.settings), self.settings.knowledge_top_k)
        self.remediation = RemediationService(
            self.repo,
            build_executor(self.settings, self.repo),
            require_approval=self.settings.require_approval,
            allow_self_approval=self.settings.allow_self_approval,
            on_server_changed=self.refresh_server,
        )
        from .agent import InvestigationService

        s = self.settings
        self.investigations = InvestigationService(self, s.investigation_max_turns, s.investigation_max_diagnostics, s.investigation_max_seconds, s.investigation_mode)

    # --- inventory ---------------------------------------------------------------

    def list_servers(self) -> list[ServerRecord]:
        return self.repo.list_servers()

    def get_server(self, server_id: str) -> ServerRecord:
        server = self.repo.get_server(server_id)
        if server is None:
            raise NotFound(f"Server {server_id} not found")
        return server

    def upsert_server(self, record: ServerRecord) -> ServerRecord:
        record.updated_at = datetime.now(timezone.utc)
        self.repo.put_server(record)
        return record

    def server_profile(self, server_id: str) -> dict:
        server = self.get_server(server_id)
        return {
            "server": server,
            "source_baseline": self.repo.get_baseline(server_id, BaselineRole.SOURCE),
            "target_baseline": self.repo.get_baseline(server_id, BaselineRole.TARGET),
            "readiness": self.repo.latest_record(Kinds.READINESS, ReadinessReport, server_id),
            "comparison": self.repo.latest_record(Kinds.COMPARISON, ComparisonReport, server_id),
            "troubleshooting": self.repo.list_records(Kinds.TROUBLESHOOTING, TroubleshootingResult, server_id)[:5],
            "remediations": self.repo.list_records(Kinds.REMEDIATION, RemediationRequest, server_id),
            "investigations": [i.model_dump(include={"id", "status", "created_at", "question", "provider", "requested_by"}) for i in self.investigations.list(server_id)[:10]],
            "snapshots": self.repo.list_baselines(server_id),
        }

    # --- ingestion ---------------------------------------------------------------

    def ingest_baseline(self, baseline: ServerBaseline, server_id: str | None = None, metadata: dict | None = None) -> dict:
        """Store a collected baseline and run the appropriate deterministic analysis."""
        sid = server_id or server_id_for(baseline.server.hostname)
        server = self.repo.get_server(sid)
        if server is None:
            if baseline.role == BaselineRole.TARGET:
                raise ValidationFailed(f"Target baseline for unknown server {sid}; ingest the source baseline first")
            server = ServerRecord(server_id=sid, hostname=baseline.server.hostname)
        for key, value in (metadata or {}).items():
            if hasattr(server, key) and value is not None:
                setattr(server, key, value)
        server.os_caption = baseline.os.caption
        server.environment = server.environment or baseline.server.environment
        if baseline.role == BaselineRole.TARGET and baseline.server.instance_id:
            server.target_instance_id = baseline.server.instance_id
        self.upsert_server(server)

        key = self.repo.put_baseline(sid, baseline)
        log.info("baseline_ingested", extra={"server_id": sid, "role": baseline.role.value, "key": key})
        result: dict = {"server_id": sid, "snapshot_key": key}
        if baseline.role == BaselineRole.SOURCE:
            result["readiness"] = self.run_readiness(sid)
        elif self.repo.get_baseline(sid, BaselineRole.SOURCE) is not None:
            result["comparison"] = self.run_comparison(sid)
        return result

    # --- deterministic analysis --------------------------------------------------

    def run_readiness(self, server_id: str) -> ReadinessReport:
        source = self.repo.get_baseline(server_id, BaselineRole.SOURCE)
        if source is None:
            raise NotFound(f"No source baseline for {server_id}")
        report = assess(server_id, source)
        self.repo.put_record(Kinds.READINESS, f"{server_id}-{report.assessed_at.strftime('%Y%m%dT%H%M%S%f')}", report, server_id)
        self.refresh_server(server_id)
        return report

    def run_comparison(self, server_id: str) -> ComparisonReport:
        source = self.repo.get_baseline(server_id, BaselineRole.SOURCE)
        target = self.repo.get_baseline(server_id, BaselineRole.TARGET)
        if source is None or target is None:
            raise NotFound(f"Both source and target baselines are required for {server_id}")
        report = compare(server_id, source, target)
        self.repo.put_record(Kinds.COMPARISON, f"{server_id}-{report.compared_at.strftime('%Y%m%dT%H%M%S%f')}", report, server_id)
        self.refresh_server(server_id)
        return report

    def refresh_server(self, server_id: str) -> ServerRecord | None:
        server = self.repo.get_server(server_id)
        if server is None:
            return None
        readiness = self.repo.latest_record(Kinds.READINESS, ReadinessReport, server_id)
        comparison = self.repo.latest_record(Kinds.COMPARISON, ComparisonReport, server_id)
        if readiness:
            server.readiness_score = readiness.score
            server.readiness_class = readiness.classification.value
            if server.stage == MigrationStage.DISCOVERED:
                server.stage = MigrationStage.ASSESSED
        if comparison:
            server.health_status = comparison.status.value
            server.open_findings = len(comparison.findings)
            server.stage = MigrationStage.VALIDATED if comparison.status.value == "healthy" else MigrationStage.REMEDIATION
        elif readiness:
            server.open_findings = len([f for f in readiness.findings if f.severity.value in ("blocker", "high", "medium")])
        return self.upsert_server(server)

    # --- AI troubleshooting ------------------------------------------------------

    def troubleshoot(self, server_id: str, question: str | None = None) -> TroubleshootingResult:
        return self.troubleshooter.run(server_id, question)

    def get_troubleshooting(self, result_id: str) -> TroubleshootingResult:
        res = self.repo.get_record(Kinds.TROUBLESHOOTING, result_id, TroubleshootingResult)
        if res is None:
            raise NotFound(f"Troubleshooting result {result_id} not found")
        return res

    # --- knowledge base ----------------------------------------------------------

    def list_incidents(self) -> list[Incident]:
        return self.repo.list_records(Kinds.INCIDENT, Incident)

    def save_incident(self, incident: Incident) -> Incident:
        self.repo.put_record(Kinds.INCIDENT, incident.id, incident, incident.server_id)
        if incident.status == IncidentStatus.RESOLVED:
            self.kb.publish(incident)
        return incident

    def confirm_resolution(self, result_id: str, root_cause_index: int, confirmed_by: str, resolution_note: str | None = None) -> Incident:
        """Turn a troubleshooting outcome that an engineer verified into a knowledge-base incident.

        This is the feedback loop: verified root causes and the runbooks that actually
        fixed them are ranked higher in future retrievals.
        """
        result = self.get_troubleshooting(result_id)
        if not 0 <= root_cause_index < len(result.root_causes):
            raise ValidationFailed("root_cause_index out of range")
        rc = result.root_causes[root_cause_index]
        target = self.repo.get_baseline(result.server_id, BaselineRole.TARGET)
        comparison = self.repo.latest_record(Kinds.COMPARISON, ComparisonReport, result.server_id)
        succeeded = [
            r for r in self.repo.list_records(Kinds.REMEDIATION, RemediationRequest, result.server_id)
            if r.status == RemediationStatus.SUCCEEDED
        ]
        # Reinforce an existing incident if the model matched one, otherwise create one.
        for inc_id in rc.related_incident_ids:
            existing = self.repo.get_record(Kinds.INCIDENT, inc_id, Incident)
            if existing is not None:
                existing.occurrences += 1
                existing.verified = True
                existing.tags = sorted(set(existing.tags) | {f"confirmed-by:{confirmed_by}"})
                return self.save_incident(existing)

        event_ids = sorted({int(r.split(":")[-1]) for r in rc.evidence_refs if r.startswith("EVT:") and r.split(":")[-1].isdigit()})
        incident = Incident(
            id=f"INC-{uuid.uuid4().hex[:6].upper()}",
            title=rc.title,
            server_id=result.server_id,
            os_family=target.os.caption if target else None,
            symptoms=[f.title for f in (comparison.findings if comparison else [])][:8],
            event_ids=event_ids,
            finding_rules=sorted({r[2:] for r in rc.evidence_refs if r.startswith("F:")}),
            root_cause=rc.explanation,
            resolution=resolution_note or "; ".join(f"{r.runbook_id} {r.parameters}" for r in succeeded) or "See linked actions",
            runbook_ids=sorted({r.runbook_id for r in succeeded}),
            status=IncidentStatus.RESOLVED,
            verified=True,
            resolved_at=datetime.now(timezone.utc),
            tags=[f"confirmed-by:{confirmed_by}", f"source:{result.provider}"],
        )
        return self.save_incident(incident)

    # --- dashboard ---------------------------------------------------------------

    def overview(self) -> dict:
        servers = self.list_servers()
        stages: dict[str, int] = {}
        readiness: dict[str, int] = {}
        health: dict[str, int] = {}
        for s in servers:
            stages[s.stage.value] = stages.get(s.stage.value, 0) + 1
            if s.readiness_class:
                readiness[s.readiness_class] = readiness.get(s.readiness_class, 0) + 1
            if s.health_status:
                health[s.health_status] = health.get(s.health_status, 0) + 1
        remediations = self.repo.list_records(Kinds.REMEDIATION, RemediationRequest)
        scores = [s.readiness_score for s in servers if s.readiness_score is not None]
        return {
            "servers": len(servers),
            "stages": stages,
            "readiness": readiness,
            "health": health,
            "avg_readiness": round(sum(scores) / len(scores)) if scores else None,
            "pending_approvals": sum(1 for r in remediations if r.status == RemediationStatus.PENDING_APPROVAL),
            "remediations": len(remediations),
            "incidents": len(self.list_incidents()),
            "mode": self.settings.mode.value,
            "ai_provider": self.troubleshooter.reasoner.name,
            "agent_provider": self.investigations.provider_name(),
            "knowledge_backend": self.kb.name,
            "executor": self.remediation.executor.name,
        }
