"""HTTP API (FastAPI). Runs locally with uvicorn and on Lambda behind API Gateway via Mangum."""

from __future__ import annotations

import threading
import time
import uuid
from functools import lru_cache
from pathlib import Path

from fastapi import Depends, FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .. import __version__
from ..config import get_settings
from ..engine import readiness_rules
from ..errors import AssuranceError, NotFound, ValidationFailed
from ..knowledge import KnowledgeQuery
from ..logs import bind, configure_logging, get_logger, reset
from ..models import BaselineRole, Incident, IncidentStatus, ServerBaseline
from ..platform import Platform
from ..remediation import list_runbooks
from ..remediation.policy import assess_command
from .auth import APPROVER, OPERATOR, Caller, get_caller, require

log = get_logger(__name__)


_platform_lock = threading.Lock()


@lru_cache(maxsize=1)
def _build_platform() -> Platform:
    platform = Platform()
    if platform.settings.is_local and platform.settings.seed_demo_data:
        from ..demo import seed

        seed(platform)
    return platform


def get_platform() -> Platform:
    # FastAPI resolves dependencies in a thread pool; the first concurrent requests must not
    # each build (and seed) their own platform.
    with _platform_lock:
        return _build_platform()


# --- request bodies ------------------------------------------------------------------


class IngestRequest(BaseModel):
    baseline: ServerBaseline
    server_id: str | None = None
    application: str | None = None
    wave: str | None = None
    owner: str | None = None


class TroubleshootRequest(BaseModel):
    question: str | None = Field(default=None, max_length=2000)


class ConfirmRequest(BaseModel):
    root_cause_index: int = 0
    note: str | None = Field(default=None, max_length=2000)


class RemediationCreate(BaseModel):
    server_id: str
    runbook_id: str
    parameters: dict[str, str] = Field(default_factory=dict)
    reason: str = Field(min_length=3, max_length=1000)
    troubleshooting_id: str | None = None


class Decision(BaseModel):
    comment: str | None = Field(default=None, max_length=1000)


class CommandCheck(BaseModel):
    command: str = Field(max_length=8000)


class IncidentCreate(BaseModel):
    title: str
    server_id: str | None = None
    symptoms: list[str] = Field(default_factory=list)
    event_ids: list[int] = Field(default_factory=list)
    finding_rules: list[str] = Field(default_factory=list)
    root_cause: str | None = None
    resolution: str | None = None
    runbook_ids: list[str] = Field(default_factory=list)
    resolved: bool = True


# --- app -----------------------------------------------------------------------------


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    app = FastAPI(title="Migration Assurance API", version=__version__)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["content-type", "authorization", "x-user", "x-roles"],
    )

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        request_id = request.headers.get("x-request-id") or uuid.uuid4().hex[:16]
        token = bind(request_id=request_id, path=request.url.path)
        start = time.perf_counter()
        try:
            response = await call_next(request)
        finally:
            reset(token)
        response.headers["x-request-id"] = request_id
        if request.url.path.startswith("/api"):
            log.info("http_request", extra={"request_id": request_id, "method": request.method, "path": request.url.path, "status": response.status_code, "ms": round((time.perf_counter() - start) * 1000, 1)})
        return response

    @app.exception_handler(AssuranceError)
    async def domain_error(request: Request, exc: AssuranceError):
        level = log.error if exc.status_code >= 500 else log.warning
        level("request_failed", extra={"code": exc.code, "error": exc.message, "path": request.url.path})
        return JSONResponse(status_code=exc.status_code, content={"error": exc.code, "message": exc.message, "details": exc.details})

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception):
        log.exception("unhandled_error", extra={"path": request.url.path})
        return JSONResponse(status_code=500, content={"error": "internal_error", "message": "Unexpected error; see logs with the request id."})

    P = Depends(get_platform)

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "mode": settings.mode.value}

    @app.get("/api/me")
    def me(caller: Caller = Depends(get_caller)):
        return {"user": caller.user, "roles": sorted(caller.roles)}

    @app.get("/api/overview")
    def overview(p: Platform = P):
        return p.overview()

    # inventory & profiles
    @app.get("/api/servers")
    def servers(p: Platform = P):
        return p.list_servers()

    @app.get("/api/servers/{server_id}")
    def server_profile(server_id: str, p: Platform = P):
        return p.server_profile(server_id)

    @app.get("/api/servers/{server_id}/baselines/{role}")
    def baseline(server_id: str, role: BaselineRole, p: Platform = P):
        b = p.repo.get_baseline(server_id, role)
        if b is None:
            raise NotFound(f"No {role.value} baseline for {server_id}")
        return b

    @app.post("/api/baselines", status_code=201)
    def ingest(body: IngestRequest, p: Platform = P, caller: Caller = Depends(get_caller)):
        meta = {"application": body.application, "wave": body.wave, "owner": body.owner}
        result = p.ingest_baseline(body.baseline, body.server_id, meta)
        log.info("baseline_uploaded", extra={"server_id": result["server_id"], "actor": caller.user})
        return result

    @app.post("/api/servers/{server_id}/readiness")
    def readiness(server_id: str, p: Platform = P):
        return p.run_readiness(server_id)

    @app.post("/api/servers/{server_id}/comparison")
    def comparison(server_id: str, p: Platform = P):
        return p.run_comparison(server_id)

    @app.get("/api/rules")
    def rules():
        return readiness_rules.catalogue()

    # AI troubleshooting
    @app.post("/api/servers/{server_id}/troubleshoot")
    def troubleshoot(server_id: str, body: TroubleshootRequest, p: Platform = P):
        return p.troubleshoot(server_id, body.question)

    @app.get("/api/troubleshooting/{result_id}")
    def troubleshooting(result_id: str, p: Platform = P):
        return p.get_troubleshooting(result_id)

    @app.post("/api/troubleshooting/{result_id}/confirm")
    def confirm(result_id: str, body: ConfirmRequest, p: Platform = P, caller: Caller = Depends(get_caller)):
        return p.confirm_resolution(result_id, body.root_cause_index, caller.user, body.note)

    # agentic investigation
    @app.post("/api/servers/{server_id}/investigations", status_code=202)
    def start_investigation(server_id: str, body: TroubleshootRequest, p: Platform = P, caller: Caller = Depends(get_caller)):
        return p.investigations.start(server_id, body.question, caller.user)

    @app.get("/api/servers/{server_id}/investigations")
    def list_investigations(server_id: str, p: Platform = P):
        return p.investigations.list(server_id)

    @app.get("/api/investigations/{investigation_id}")
    def get_investigation(investigation_id: str, p: Platform = P):
        return p.investigations.get(investigation_id)

    @app.get("/api/diagnostics")
    def diagnostics():
        from ..agent import DIAGNOSTICS

        return [{"id": d.id, "title": d.title, "when_to_use": d.when_to_use, "ssm_document": d.ssm_document, "script": d.script, "parameters": [p.__dict__ for p in d.parameters]} for d in DIAGNOSTICS.values()]

    # remediation
    @app.get("/api/runbooks")
    def runbooks():
        return list_runbooks()

    @app.post("/api/policy/check-command")
    def check_command(body: CommandCheck):
        verdict = assess_command(body.command)
        return {"classification": verdict.classification, "reasons": verdict.reasons, "executable": False}

    @app.get("/api/remediations")
    def remediations(server_id: str | None = None, p: Platform = P):
        return p.remediation.list(server_id)

    @app.post("/api/remediations", status_code=201)
    def create_remediation(body: RemediationCreate, p: Platform = P, caller: Caller = Depends(get_caller)):
        return p.remediation.request(body.server_id, body.runbook_id, body.parameters, body.reason, caller.user, body.troubleshooting_id)

    @app.post("/api/remediations/{request_id}/approve")
    def approve(request_id: str, body: Decision, p: Platform = P, caller: Caller = Depends(require(APPROVER))):
        return p.remediation.approve(request_id, caller.user, body.comment)

    @app.post("/api/remediations/{request_id}/reject")
    def reject(request_id: str, body: Decision, p: Platform = P, caller: Caller = Depends(require(APPROVER))):
        return p.remediation.reject(request_id, caller.user, body.comment)

    @app.post("/api/remediations/{request_id}/execute")
    def execute(request_id: str, p: Platform = P, caller: Caller = Depends(require(OPERATOR))):
        return p.remediation.execute(request_id, caller.user)

    @app.post("/api/remediations/{request_id}/refresh")
    def refresh(request_id: str, p: Platform = P):
        return p.remediation.refresh(request_id)

    # knowledge base
    @app.get("/api/incidents")
    def incidents(p: Platform = P):
        return p.list_incidents()

    @app.post("/api/incidents", status_code=201)
    def create_incident(body: IncidentCreate, p: Platform = P, caller: Caller = Depends(get_caller)):
        incident = Incident(
            id=f"INC-{uuid.uuid4().hex[:6].upper()}",
            title=body.title,
            server_id=body.server_id,
            symptoms=body.symptoms,
            event_ids=body.event_ids,
            finding_rules=body.finding_rules,
            root_cause=body.root_cause,
            resolution=body.resolution,
            runbook_ids=body.runbook_ids,
            status=IncidentStatus.RESOLVED if body.resolved else IncidentStatus.OPEN,
            tags=[f"created-by:{caller.user}"],
        )
        return p.save_incident(incident)

    @app.get("/api/knowledge/search")
    def knowledge_search(q: str = Query(min_length=2, max_length=500), event_id: list[int] = Query(default=[]), p: Platform = P):
        return [h.to_dict() for h in p.kb.retrieve(KnowledgeQuery(text=q, event_ids=event_id), top_k=8)]

    # demo
    @app.post("/api/demo/reset")
    def demo_reset(p: Platform = P):
        if not settings.is_local:
            raise ValidationFailed("Demo reset is only available in local mode")
        from ..demo import seed

        return seed(p, reset=True)

    # Serve the built dashboard when present (local mode convenience).
    dist = Path(__file__).resolve().parents[3] / "frontend" / "dist"
    if dist.exists():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{path:path}", include_in_schema=False)
        def spa(path: str):
            if path.startswith("api/"):
                raise NotFound("Unknown API route")
            return FileResponse(dist / "index.html")

    return app


app = create_app()
