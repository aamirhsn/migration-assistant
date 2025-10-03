"""Controlled remediation workflow.

    request ──► pending_approval ──approve──► approved ──execute──► succeeded / failed
                        │                                              │
                        └──reject──► rejected            post-remediation validation

Guarantees:

* only catalogued runbooks with policy-valid parameters can be requested or executed
  (validated at request time *and* again at execution time);
* the approver must be a different person from the requester (configurable for demos);
* every transition is appended to the request's audit trail and logged as structured
  JSON (and, in AWS, the underlying SSM and DynamoDB calls are recorded by CloudTrail);
* after a successful run the relevant validation checks are re-run and the before/after
  result is stored on the request.
"""

from __future__ import annotations

import uuid

from ..engine import compare
from ..errors import Conflict, NotFound, PolicyViolation
from ..logs import get_logger
from ..models import (
    AuditEvent,
    BaselineRole,
    ComparisonReport,
    RemediationRequest,
    RemediationStatus,
)
from ..storage import Kinds, Repository
from .catalog import get_runbook
from .executor import Executor
from .policy import render_script, validate_runbook_request

log = get_logger(__name__)


class RemediationService:
    def __init__(self, repo: Repository, executor: Executor, require_approval: bool = True, allow_self_approval: bool = False, on_server_changed=None):
        self.repo = repo
        self.executor = executor
        self.require_approval = require_approval
        self.allow_self_approval = allow_self_approval
        self.on_server_changed = on_server_changed  # callback(server_id) to refresh inventory

    def _get(self, request_id: str) -> RemediationRequest:
        req = self.repo.get_record(Kinds.REMEDIATION, request_id, RemediationRequest)
        if req is None:
            raise NotFound(f"Remediation request {request_id} not found")
        return req

    def _save(self, req: RemediationRequest) -> RemediationRequest:
        self.repo.put_record(Kinds.REMEDIATION, req.id, req, req.server_id)
        return req

    def _audit(self, req: RemediationRequest, actor: str, action: str, detail: str | None = None) -> None:
        req.audit.append(AuditEvent(actor=actor, action=action, detail=detail))
        log.info("remediation_" + action, extra={"request_id": req.id, "server_id": req.server_id, "runbook": req.runbook_id, "actor": actor, "detail": detail})

    def list(self, server_id: str | None = None) -> list[RemediationRequest]:
        return self.repo.list_records(Kinds.REMEDIATION, RemediationRequest, server_id)

    def get(self, request_id: str) -> RemediationRequest:
        return self._get(request_id)

    def request(self, server_id: str, runbook_id: str, parameters: dict[str, str], reason: str, requested_by: str, troubleshooting_id: str | None = None) -> RemediationRequest:
        if self.repo.get_server(server_id) is None:
            raise NotFound(f"Server {server_id} not found")
        runbook, clean = validate_runbook_request(runbook_id, parameters)
        req = RemediationRequest(
            id=f"rem-{uuid.uuid4().hex[:10]}",
            server_id=server_id,
            runbook_id=runbook.id,
            parameters=clean,
            reason=reason,
            requested_by=requested_by,
            source_troubleshooting_id=troubleshooting_id,
        )
        self._audit(req, requested_by, "requested", f"{runbook.title}; risk {runbook.risk}")
        if not self.require_approval:
            req.status = RemediationStatus.APPROVED
            req.approved_by = "policy:auto"
            self._audit(req, "policy", "auto_approved", "MA_REQUIRE_APPROVAL=false")
        return self._save(req)

    def approve(self, request_id: str, approver: str, comment: str | None = None) -> RemediationRequest:
        req = self._get(request_id)
        if req.status != RemediationStatus.PENDING_APPROVAL:
            raise Conflict(f"Request is {req.status.value}, not pending approval")
        if approver.strip().lower() == req.requested_by.strip().lower() and not self.allow_self_approval:
            raise PolicyViolation("Requester cannot approve their own remediation (separation of duties)")
        req.status = RemediationStatus.APPROVED
        req.approved_by = approver
        self._audit(req, approver, "approved", comment)
        return self._save(req)

    def reject(self, request_id: str, approver: str, comment: str | None = None) -> RemediationRequest:
        req = self._get(request_id)
        if req.status != RemediationStatus.PENDING_APPROVAL:
            raise Conflict(f"Request is {req.status.value}, not pending approval")
        req.status = RemediationStatus.REJECTED
        self._audit(req, approver, "rejected", comment)
        return self._save(req)

    def execute(self, request_id: str, actor: str) -> RemediationRequest:
        req = self._get(request_id)
        if req.status != RemediationStatus.APPROVED:
            raise Conflict(f"Request is {req.status.value}; only approved requests can be executed")
        # Re-validate: the catalogue or policy may have changed since approval.
        runbook, params = validate_runbook_request(req.runbook_id, req.parameters)
        server = self.repo.get_server(req.server_id)
        script = render_script(runbook, params)

        before = self._checks(req.server_id)
        req.status = RemediationStatus.EXECUTING
        self._audit(req, actor, "execution_started", f"executor={self.executor.name}")
        self._save(req)

        try:
            result = self.executor.execute(req.server_id, server.target_instance_id if server else None, runbook, params, script, f"{req.id} {runbook.id}")
        except Exception as exc:  # recorded on the request, then re-raised to the caller
            req.status = RemediationStatus.FAILED
            req.output = str(exc)
            self._audit(req, actor, "execution_error", str(exc))
            self._save(req)
            raise

        req.command_id = result.command_id
        req.output = result.output
        if result.status == "in_progress":
            self._audit(req, "ssm", "execution_in_progress", result.command_id)
            return self._save(req)
        return self._finish(req, result.status, before)

    def refresh(self, request_id: str) -> RemediationRequest:
        """Poll an in-progress SSM command (used by Step Functions or the UI)."""
        req = self._get(request_id)
        if req.status != RemediationStatus.EXECUTING or not req.command_id:
            return req
        server = self.repo.get_server(req.server_id)
        result = self.executor.poll(req.command_id, server.target_instance_id if server else "")
        req.output = result.output or req.output
        if result.status == "in_progress":
            return self._save(req)
        return self._finish(req, result.status, None)

    def _finish(self, req: RemediationRequest, status: str, before: dict | None) -> RemediationRequest:
        runbook = get_runbook(req.runbook_id)
        req.status = RemediationStatus.SUCCEEDED if status == "succeeded" else RemediationStatus.FAILED
        self._audit(req, "executor", f"execution_{status}")
        if req.status == RemediationStatus.SUCCEEDED:
            after = self._checks(req.server_id, persist=True)
            checks = list(runbook.revalidate_checks) if runbook else []
            req.validation = {
                "checks": checks,
                "before": {k: (before or {}).get(k) for k in checks},
                "after": {k: after.get(k) for k in checks},
                "passed": all(after.get(k) == "pass" for k in checks) if checks else None,
                "health_status": after.get("_status"),
            }
            self._audit(req, "validator", "post_validation", f"passed={req.validation['passed']} status={after.get('_status')}")
        self._save(req)
        if self.on_server_changed:
            self.on_server_changed(req.server_id)
        return req

    def _checks(self, server_id: str, persist: bool = False) -> dict:
        source = self.repo.get_baseline(server_id, BaselineRole.SOURCE)
        target = self.repo.get_baseline(server_id, BaselineRole.TARGET)
        if not (source and target):
            return {}
        report: ComparisonReport = compare(server_id, source, target)
        if persist:
            self.repo.put_record(Kinds.COMPARISON, f"{server_id}-{report.compared_at.strftime('%Y%m%dT%H%M%S%f')}", report, server_id)
        return {**report.checks, "_status": report.status.value}
