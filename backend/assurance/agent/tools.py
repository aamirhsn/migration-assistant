"""Tools available to the investigation agent.

Design rules
------------
* Every tool is read-only except ``propose_remediation`` (which only *records* a proposal
  for a human to request and approve) and ``finish_investigation`` (which ends the loop).
* Inputs are validated here, independently of the model's schema adherence.
* Each result is prefixed with a step id (``[S4]``). Conclusions must cite step ids, so every
  claim traces back to something the agent actually observed.
* Results are truncated so one tool call cannot flood the context window.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

from ..errors import AssuranceError, PolicyViolation
from ..knowledge import KnowledgeQuery
from ..models import (
    BaselineRole,
    ComparisonReport,
    Investigation,
    InvestigationConclusion,
    InvestigationStep,
    ProposedRemediation,
    ReadinessReport,
    RootCause,
)
from ..remediation.catalog import RUNBOOKS
from ..remediation.policy import validate_runbook_request
from ..storage import Kinds
from .diagnostics import DIAGNOSTICS

MAX_OUTPUT = 6000

SECTIONS = [
    "server",
    "os",
    "hardware",
    "network",
    "dns",
    "identity",
    "applications",
    "services",
    "scheduled_tasks",
    "service_accounts",
    "certificates",
    "performance",
    "roles_features",
]


def _params_schema() -> dict:
    return {
        "type": "array",
        "description": "Parameters as name/value pairs; use [] when the item declares none.",
        "items": {
            "type": "object",
            "properties": {"name": {"type": "string"}, "value": {"type": "string"}},
            "required": ["name", "value"],
            "additionalProperties": False,
        },
    }


def tool_definitions() -> list[dict]:
    diag_lines = "\n".join(
        f"- {d.id}: {d.title}. {d.when_to_use} Parameters: {', '.join(p.name for p in d.parameters) or 'none'}."
        for d in DIAGNOSTICS.values()
    )
    runbook_lines = "\n".join(
        f"- {r.id}: {r.title} (risk {r.risk}). Parameters: {', '.join(f'{p.name} e.g. {p.example}' for p in r.parameters) or 'none'}."
        for r in RUNBOOKS.values()
    )
    tools = [
        {
            "name": "get_validation_report",
            "description": "Get the deterministic post-migration validation for this server: check results, findings (ids like F:VAL-DNS-001) and unexpected source-vs-target differences. Call this first.",
            "input_schema": {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        },
        {
            "name": "get_readiness_report",
            "description": "Get the pre-migration readiness findings for the source server. Use when you need to know whether a problem already existed before migration.",
            "input_schema": {"type": "object", "properties": {}, "required": [], "additionalProperties": False},
        },
        {
            "name": "get_configuration",
            "description": "Read one section of the collected baseline for the on-premises source or the migrated target. Use it to compare specific configuration (e.g. a service's logon account, DNS servers, time source) between source and target.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "role": {"type": "string", "enum": ["source", "target"]},
                    "section": {"type": "string", "enum": SECTIONS},
                    "name_filter": {"anyOf": [{"type": "string"}, {"type": "null"}], "description": "Optional case-insensitive substring to filter list items by name; null for everything."},
                },
                "required": ["role", "section", "name_filter"],
                "additionalProperties": False,
            },
        },
        {
            "name": "search_event_logs",
            "description": "Search collected Windows event log errors/warnings (grouped by source and id). Use to find evidence for a hypothesis; compare role=source to see whether an error pre-dates the migration.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "role": {"type": "string", "enum": ["source", "target"]},
                    "event_ids": {"type": "array", "items": {"type": "integer"}, "description": "Event ids to match; [] for any."},
                    "text": {"anyOf": [{"type": "string"}, {"type": "null"}], "description": "Substring to match in source or message; null for any."},
                },
                "required": ["role", "event_ids", "text"],
                "additionalProperties": False,
            },
        },
        {
            "name": "search_knowledge_base",
            "description": "Search historical migration incidents with confirmed root causes and resolutions. Use once you have symptoms or event ids, to check whether this pattern has been seen and what fixed it.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Symptoms in plain words."},
                    "event_ids": {"type": "array", "items": {"type": "integer"}},
                },
                "required": ["query", "event_ids"],
                "additionalProperties": False,
            },
        },
        {
            "name": "run_diagnostic",
            "description": "Run an approved READ-ONLY diagnostic on the migrated target instance (via AWS Systems Manager) and get its live output. Use to confirm or rule out a hypothesis. Limited budget: choose the check that best discriminates between your hypotheses.\nAvailable diagnostics:\n" + diag_lines,
            "input_schema": {
                "type": "object",
                "properties": {"diagnostic_id": {"type": "string", "enum": list(DIAGNOSTICS)}, "parameters": _params_schema()},
                "required": ["diagnostic_id", "parameters"],
                "additionalProperties": False,
            },
        },
        {
            "name": "propose_remediation",
            "description": "Propose an approved runbook to fix a confirmed cause. This does NOT execute anything: an engineer reviews the proposal, requests it, and a second person approves it. Propose in the order the fixes must be applied (upstream causes first). Never put secrets in parameters; runbooks take a Secrets Manager secret id.\nRunbooks:\n" + runbook_lines,
            "input_schema": {
                "type": "object",
                "properties": {
                    "runbook_id": {"type": "string", "enum": list(RUNBOOKS)},
                    "parameters": _params_schema(),
                    "rationale": {"type": "string"},
                    "addresses_root_cause": {"type": "string", "description": "Title of the root cause this fixes."},
                },
                "required": ["runbook_id", "parameters", "rationale", "addresses_root_cause"],
                "additionalProperties": False,
            },
        },
        {
            "name": "finish_investigation",
            "description": "End the investigation with your conclusion. Call exactly once, when the evidence supports a conclusion or the budget is nearly spent. Order root causes upstream-first. Every root cause must cite step ids (S1, S2…) and/or finding ids (F:…) or incidents (KB:…) you actually saw.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "summary": {"type": "string"},
                    "root_causes": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "title": {"type": "string"},
                                "explanation": {"type": "string"},
                                "confidence": {"type": "number", "description": "0.0-1.0; 0.8+ only when a diagnostic confirmed it."},
                                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                            },
                            "required": ["title", "explanation", "confidence", "evidence_refs"],
                            "additionalProperties": False,
                        },
                    },
                    "next_checks": {"type": "array", "items": {"type": "string"}, "description": "What an engineer should verify next, if anything."},
                },
                "required": ["summary", "root_causes", "next_checks"],
                "additionalProperties": False,
            },
        },
    ]
    return [{**t, "strict": True} for t in tools]


@dataclass
class ToolOutcome:
    step: InvestigationStep
    content: str
    finished: bool = False


@dataclass
class Toolbox:
    """Executes tool calls for one investigation and enforces budgets."""

    platform: Any
    investigation: Investigation
    diagnostic_runner: Any
    seen_refs: set[str] = field(default_factory=set)

    def _step_id(self) -> str:
        return f"S{len(self.investigation.steps) + 1}"

    def execute(self, name: str, args: dict, reasoning: str | None, turn: int) -> ToolOutcome:
        step_id = self._step_id()
        started = time.perf_counter()
        is_error = False
        finished = False
        try:
            handler = getattr(self, f"_tool_{name}", None)
            if handler is None:
                raise ToolError(f"Unknown tool {name}")
            summary, output, finished = handler(args or {}, step_id)
        except (ToolError, AssuranceError) as exc:
            is_error = True
            message = getattr(exc, "message", str(exc))
            summary, output = f"Rejected: {message}", f"Error: {message}"
        output = output if len(output) <= MAX_OUTPUT else output[:MAX_OUTPUT] + f"\n… truncated {len(output) - MAX_OUTPUT} chars"
        step = InvestigationStep(
            id=step_id,
            turn=turn,
            tool=name,
            input=args or {},
            reasoning=(reasoning or None) and reasoning[:2000],
            summary=summary,
            output=output,
            is_error=is_error,
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
        self.investigation.steps.append(step)
        self.seen_refs.add(step_id)
        return ToolOutcome(step, f"[{step_id}] {output}", finished)

    # --- tools ---------------------------------------------------------------------

    def _tool_get_validation_report(self, args, sid):
        report = self.platform.repo.latest_record(Kinds.COMPARISON, ComparisonReport, self.investigation.server_id)
        if report is None:
            return "No validation report yet", "No target baseline has been compared yet; only pre-migration data exists.", False
        self.seen_refs.update(f"F:{f.rule_id}" for f in report.findings)
        unexpected = [d for d in report.diffs if not d.expected][:40]
        body = {
            "status": report.status.value,
            "summary": report.summary,
            "checks": report.checks,
            "findings": [{"id": f"F:{f.rule_id}", "severity": f.severity.value, "title": f.title, "detail": f.detail} for f in report.findings],
            "unexpected_differences": [{"category": d.category.value, "item": d.item, "kind": d.kind.value, "source": d.source_value, "target": d.target_value} for d in unexpected],
        }
        failed = [k for k, v in report.checks.items() if v == "fail"]
        return f"Validation {report.status.value}; failed: {', '.join(failed) or 'none'}", json.dumps(body, default=str, indent=1), False

    def _tool_get_readiness_report(self, args, sid):
        report = self.platform.repo.latest_record(Kinds.READINESS, ReadinessReport, self.investigation.server_id)
        if report is None:
            return "No readiness report", "No source baseline has been assessed.", False
        self.seen_refs.update(f"F:{f.rule_id}" for f in report.findings)
        body = {"score": report.score, "classification": report.classification.value, "findings": [{"id": f"F:{f.rule_id}", "severity": f.severity.value, "title": f.title} for f in report.findings]}
        return f"Readiness {report.score}/100 ({report.classification.value})", json.dumps(body, indent=1), False

    def _baseline(self, role: str):
        try:
            r = BaselineRole(role)
        except ValueError as exc:
            raise ToolError("role must be source or target") from exc
        b = self.platform.repo.get_baseline(self.investigation.server_id, r)
        if b is None:
            raise ToolError(f"No {role} baseline collected")
        return b

    def _tool_get_configuration(self, args, sid):
        section = args.get("section")
        if section not in SECTIONS:
            raise ToolError(f"section must be one of {', '.join(SECTIONS)}")
        b = self._baseline(args.get("role", ""))
        data = json.loads(b.model_dump_json(include={section}))[section]
        flt = (args.get("name_filter") or "").lower()
        if flt and isinstance(data, list):
            data = [x for x in data if flt in json.dumps(x).lower()]
        count = f" ({len(data)} items)" if isinstance(data, list) else ""
        return f"{args['role']} {section}{' matching ' + repr(flt) if flt else ''}{count}", json.dumps(data, default=str, indent=1), False

    def _tool_search_event_logs(self, args, sid):
        b = self._baseline(args.get("role", ""))
        ids = set(args.get("event_ids") or [])
        text = (args.get("text") or "").lower()
        hits = [e for e in b.event_logs if (not ids or e.event_id in ids) and (not text or text in e.source.lower() or text in e.message.lower())]
        for e in hits:
            self.seen_refs.add(f"EVT:{e.source}:{e.event_id}")
        body = "\n".join(f"{e.level} {e.source} {e.event_id} x{e.count} ({e.time_created:%Y-%m-%d %H:%M}): {e.message[:500]}" for e in hits[:40])
        return f"{len(hits)} {args['role']} event(s)", body or "No matching events.", False

    def _tool_search_knowledge_base(self, args, sid):
        hits = self.platform.kb.retrieve(KnowledgeQuery(text=str(args.get("query", ""))[:1000], event_ids=[int(x) for x in args.get("event_ids") or []]), top_k=5)
        self.seen_refs.update(f"KB:{h.incident_id}" for h in hits)
        body = "\n\n".join(
            f"KB:{h.incident_id} score={h.score} {'verified' if h.verified else 'unverified'} – {h.title}\nRoot cause: {h.root_cause}\nResolution: {h.resolution}\nRunbooks: {', '.join(h.runbook_ids) or 'none'}"
            for h in hits
        )
        return f"{len(hits)} similar incident(s){': ' + ', '.join(h.incident_id for h in hits) if hits else ''}", body or "No similar incidents.", False

    def _tool_run_diagnostic(self, args, sid):
        budget = self.investigation.budget
        if budget.diagnostics >= budget.max_diagnostics:
            raise ToolError(f"Diagnostic budget exhausted ({budget.max_diagnostics}). Conclude with the evidence you have.")
        diag = DIAGNOSTICS.get(args.get("diagnostic_id", ""))
        if diag is None:
            raise ToolError("Unknown diagnostic id")
        params = _pairs(args.get("parameters"))
        allowed = {p.name: p for p in diag.parameters}
        if set(params) - set(allowed):
            raise ToolError(f"Unknown parameter(s): {', '.join(sorted(set(params) - set(allowed)))}")
        for name, spec in allowed.items():
            value = params.get(name, "")
            if not re.fullmatch(spec.pattern, value):
                raise ToolError(f"Parameter {name} missing or not permitted (format like {spec.example})")
        budget.diagnostics += 1
        ok, output = self.diagnostic_runner.run(self.investigation.server_id, diag, params)
        label = diag.title + (f" ({', '.join(params.values())})" if params else "")
        return f"{label}: {'completed' if ok else 'failed to run'}", output, False

    def _tool_propose_remediation(self, args, sid):
        params = _pairs(args.get("parameters"))
        proposal = ProposedRemediation(step_id=sid, runbook_id=str(args.get("runbook_id")), parameters=params, rationale=str(args.get("rationale", ""))[:1500], addresses=args.get("addresses_root_cause"))
        try:
            validate_runbook_request(proposal.runbook_id, params)
            proposal.executable = True
            proposal.policy_notes.append("Passes policy. Requires a human to request it and a second person to approve.")
            result = f"Proposal recorded as {sid}. It will be shown to the engineer for request and approval; nothing has been executed."
        except PolicyViolation as exc:
            proposal.policy_notes.append(f"Rejected by policy: {exc.message}")
            result = f"Proposal rejected by policy: {exc.message}. Fix the parameters or choose another runbook."
        self.investigation.proposals.append(proposal)
        return f"Proposed {proposal.runbook_id}{'' if proposal.executable else ' (rejected by policy)'}", result, False

    def _tool_finish_investigation(self, args, sid):
        warnings = self.investigation.warnings
        root_causes = []
        for rc in args.get("root_causes") or []:
            refs = [r for r in rc.get("evidence_refs", []) if r in self.seen_refs]
            dropped = [r for r in rc.get("evidence_refs", []) if r not in self.seen_refs]
            if dropped:
                warnings.append(f"Removed citations the agent never observed from '{rc.get('title')}': {', '.join(dropped[:6])}")
            confidence = max(0.0, min(1.0, float(rc.get("confidence", 0))))
            if not refs:
                confidence = min(confidence, 0.3)
                warnings.append(f"'{rc.get('title')}' cites no observed evidence; confidence capped at 30%.")
            root_causes.append(
                RootCause(
                    title=str(rc.get("title", ""))[:300],
                    explanation=str(rc.get("explanation", ""))[:4000],
                    confidence=round(confidence, 2),
                    evidence_refs=refs,
                    related_incident_ids=[r[3:] for r in refs if r.startswith("KB:")],
                )
            )
        self.investigation.conclusion = InvestigationConclusion(summary=str(args.get("summary", ""))[:4000], root_causes=root_causes, next_checks=[str(x)[:500] for x in args.get("next_checks") or []][:10])
        return f"Concluded with {len(root_causes)} root cause(s)", "Investigation closed.", True


class ToolError(Exception):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def _pairs(raw) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in raw or []:
        if isinstance(item, dict) and "name" in item:
            out[str(item["name"])] = str(item.get("value", "")).strip()
    return out
