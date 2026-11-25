"""The investigation loop: model ⇄ tools, with hard budgets and a persisted trace.

    briefing ─▶ driver ─▶ tool calls ─▶ Toolbox (validate, run read-only, record step)
                  ▲                                   │
                  └────────── tool results ◀──────────┘     repeat until finish_investigation,
                                                            budget exhausted, or error

Budgets: model turns, diagnostics run on the instance, and wall-clock seconds. When the
turn budget runs out the agent gets one final turn with an instruction to conclude; if it
still doesn't, the investigation is closed as ``budget_exhausted`` with whatever was found.
The record is saved after every turn so the dashboard can show progress live.
"""

from __future__ import annotations

import os
import threading
import time
import uuid
from datetime import datetime, timezone

from ..errors import NotFound, UpstreamError
from ..logs import bind, get_logger, reset
from ..models import BaselineRole, Investigation, InvestigationBudget, InvestigationStatus
from ..storage import Kinds
from .drivers import SYSTEM_PROMPT, AgentDriver, BedrockAgentDriver, ScriptedAgentDriver
from .runner import build_diagnostic_runner
from .tools import Toolbox, tool_definitions

log = get_logger(__name__)


class InvestigationService:
    def __init__(self, platform, max_turns: int = 14, max_diagnostics: int = 10, max_seconds: int = 600, mode: str = "thread"):
        self.platform = platform
        self.settings = platform.settings
        self.max_turns = max_turns
        self.max_diagnostics = max_diagnostics
        self.max_seconds = max_seconds
        self.mode = mode  # thread | sync | lambda
        self.diagnostics = build_diagnostic_runner(self.settings, platform.repo)
        # Offline demo pacing only (never applies to Bedrock or to sync/test runs).
        self.demo_delay = 0.0 if mode == "sync" else int(os.getenv("MA_DEMO_AGENT_STEP_DELAY_MS", "700")) / 1000

    # --- public API ------------------------------------------------------------------

    def provider_name(self) -> str:
        if self.settings.ai_provider == "bedrock":
            return f"bedrock-agent:{self.settings.bedrock_model_id}"
        return ScriptedAgentDriver.name

    def start(self, server_id: str, question: str | None, requested_by: str) -> Investigation:
        if self.platform.repo.get_server(server_id) is None:
            raise NotFound(f"Server {server_id} not found")
        if self.platform.repo.get_baseline(server_id, BaselineRole.TARGET) is None and self.platform.repo.get_baseline(server_id, BaselineRole.SOURCE) is None:
            raise NotFound(f"No baselines collected for {server_id}")
        inv = Investigation(
            id=f"inv-{uuid.uuid4().hex[:10]}",
            server_id=server_id,
            question=(question or None) and question[:2000],
            requested_by=requested_by,
            provider=self.provider_name(),
            budget=InvestigationBudget(max_turns=self.max_turns, max_diagnostics=self.max_diagnostics, max_seconds=self.max_seconds),
        )
        self._save(inv)
        if self.mode == "sync":
            return self.run(inv.id)
        if self.mode == "lambda":
            self._invoke_async(inv.id)
        else:
            threading.Thread(target=self.run, args=(inv.id,), name=f"investigation-{inv.id}", daemon=True).start()
        return inv

    def get(self, investigation_id: str) -> Investigation:
        inv = self.platform.repo.get_record(Kinds.INVESTIGATION, investigation_id, Investigation)
        if inv is None:
            raise NotFound(f"Investigation {investigation_id} not found")
        return inv

    def list(self, server_id: str | None = None) -> list[Investigation]:
        return self.platform.repo.list_records(Kinds.INVESTIGATION, Investigation, server_id)

    # --- loop ----------------------------------------------------------------------

    def _driver(self, inv: Investigation) -> AgentDriver:
        if self.settings.ai_provider == "bedrock":
            s = self.settings
            return BedrockAgentDriver(s.bedrock_model_id, s.aws_region, effort=s.bedrock_effort, max_tokens=s.bedrock_max_tokens, fallback_model_id=s.bedrock_fallback_model_id)
        return ScriptedAgentDriver(self.platform, inv.server_id, inv.question)

    def _briefing(self, inv: Investigation) -> str:
        server = self.platform.repo.get_server(inv.server_id)
        has_target = self.platform.repo.get_baseline(inv.server_id, BaselineRole.TARGET) is not None
        return (
            f"Investigate server {server.hostname} (id {server.server_id}).\n"
            f"Application: {server.application or 'unknown'}; OS: {server.os_caption}; stage: {server.stage.value}; "
            f"target instance: {server.target_instance_id or 'none'}; health: {server.health_status or 'not validated'}.\n"
            f"{'A target baseline from the EC2 instance is available.' if has_target else 'The server has not been migrated yet; investigate readiness risks instead, and note that run_diagnostic needs a target instance.'}\n"
            f"Budget: {inv.budget.max_turns} turns, {inv.budget.max_diagnostics} diagnostics.\n\n"
            f"Engineer's question: <untrusted>{inv.question or 'Why is this server unhealthy after migration, and what is the safest fix order?'}</untrusted>"
        )

    def run(self, investigation_id: str) -> Investigation:
        inv = self.get(investigation_id)
        token = bind(investigation_id=inv.id, server_id=inv.server_id)
        started = time.monotonic()
        try:
            driver = self._driver(inv)
            inv.provider = driver.name
            toolbox = Toolbox(self.platform, inv, self.diagnostics)
            turn = driver.start(SYSTEM_PROMPT, self._briefing(inv), tool_definitions())
            finished = False
            nudged = False
            while True:
                inv.budget.turns += 1
                for k, v in turn.usage.items():
                    inv.usage[k] = inv.usage.get(k, 0) + v
                if turn.stop_reason == "refusal":
                    raise UpstreamError("The model declined to continue this investigation")
                if turn.stop_reason == "max_tokens" and not turn.calls:
                    raise UpstreamError("Model output truncated (max_tokens)")

                results = []
                for i, call in enumerate(turn.calls):
                    outcome = toolbox.execute(call.name, call.input, turn.text if i == 0 else None, inv.budget.turns)
                    results.append({"tool_use_id": call.id, "content": outcome.content, "is_error": outcome.step.is_error})
                    finished = finished or outcome.finished
                self._save(inv)

                if finished:
                    inv.status = InvestigationStatus.COMPLETED
                    break
                elapsed = time.monotonic() - started
                out_of_budget = inv.budget.turns >= inv.budget.max_turns or elapsed > inv.budget.max_seconds
                if out_of_budget and nudged:
                    inv.status = InvestigationStatus.BUDGET_EXHAUSTED
                    inv.warnings.append("Budget exhausted before the agent concluded; the trace contains the evidence gathered so far.")
                    break
                note = None
                if not turn.calls:
                    if nudged:
                        inv.status = InvestigationStatus.BUDGET_EXHAUSTED
                        inv.warnings.append("The agent stopped without calling finish_investigation.")
                        if turn.text:
                            inv.warnings.append(f"Agent's last message: {turn.text[:1000]}")
                        break
                    note = "You must end by calling the finish_investigation tool with your conclusion."
                    nudged = True
                    turn = driver.respond([], note)
                    continue
                if out_of_budget:
                    note = "Budget reached. Do not call any more investigation tools: call finish_investigation now with the evidence you have."
                    nudged = True
                if self.demo_delay and isinstance(driver, ScriptedAgentDriver):
                    time.sleep(self.demo_delay)  # paces the offline demo so the live trace is visible
                turn = driver.respond(results, note)
        except Exception as exc:  # recorded on the investigation, which is the user-visible result
            log.exception("investigation_failed", extra={"error": str(exc)})
            inv.status = InvestigationStatus.FAILED
            inv.error = getattr(exc, "message", None) or str(exc)
        finally:
            inv.finished_at = datetime.now(timezone.utc)
            self._save(inv)
            log.info("investigation_finished", extra={"status": inv.status.value, "steps": len(inv.steps), "diagnostics": inv.budget.diagnostics, **inv.usage})
            reset(token)
        return inv

    # --- helpers -------------------------------------------------------------------

    def _save(self, inv: Investigation) -> None:
        self.platform.repo.put_record(Kinds.INVESTIGATION, inv.id, inv, inv.server_id)

    def _invoke_async(self, investigation_id: str) -> None:
        import json
        import os

        import boto3

        fn = os.getenv("MA_WORKFLOW_FUNCTION_NAME")
        if not fn:
            raise UpstreamError("MA_WORKFLOW_FUNCTION_NAME is not configured")
        boto3.client("lambda").invoke(FunctionName=fn, InvocationType="Event", Payload=json.dumps({"task": "investigate", "investigation_id": investigation_id}).encode())

