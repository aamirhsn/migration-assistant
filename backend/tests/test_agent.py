import re
from types import SimpleNamespace

import pytest

from assurance.agent.diagnostics import DIAGNOSTICS
from assurance.agent.drivers import AgentDriver, AgentTurn, BedrockAgentDriver, ToolCall
from assurance.agent.investigator import InvestigationService
from assurance.agent.tools import tool_definitions
from assurance.errors import UpstreamError
from assurance.models import InvestigationStatus
from assurance.remediation.policy import assess_command


@pytest.fixture()
def service(platform):
    return InvestigationService(platform, max_turns=6, max_diagnostics=3, mode="sync")


# --- offline agent on the demo estate ------------------------------------------------


def test_offline_investigation_confirms_dns_root_cause(platform):
    inv = InvestigationService(platform, mode="sync").start("app-payroll01", None, "alice")
    assert inv.status == InvestigationStatus.COMPLETED
    assert inv.provider.startswith("offline-scripted")
    top = inv.conclusion.root_causes[0]
    assert "resolvers" in top.title.lower() and top.confidence >= 0.8
    step_ids = {s.id for s in inv.steps}
    diag_steps = {s.id for s in inv.steps if s.tool == "run_diagnostic"}
    assert set(top.evidence_refs) & diag_steps, "root cause must cite a live diagnostic"
    assert all(r in step_ids or r.startswith(("F:", "KB:", "EVT:")) for rc in inv.conclusion.root_causes for r in rc.evidence_refs)
    assert [p.runbook_id for p in inv.proposals][:2] == ["RB-DNS-SET-SERVERS", "RB-SECURE-CHANNEL-REPAIR"]
    assert all(p.executable for p in inv.proposals)
    assert not inv.warnings
    assert platform.remediation.list("app-payroll01") == [], "the agent must never create or run remediation"


def test_diagnostics_reflect_applied_fixes(platform):
    r = platform.remediation
    req = r.request("app-payroll01", "RB-DNS-SET-SERVERS", {"InterfaceAlias": "Ethernet", "DnsServers": "10.10.0.10,10.10.0.11"}, "fix", "alice")
    r.approve(req.id, "bob")
    r.execute(req.id, "bob")
    inv = InvestigationService(platform, mode="sync").start("app-payroll01", None, "alice")
    titles = [rc.title.lower() for rc in inv.conclusion.root_causes]
    assert not any("resolvers" in t for t in titles)
    assert "secure channel" in inv.conclusion.root_causes[0].title.lower() or "computer account" in titles[0]
    sc = next(s for s in inv.steps if s.input.get("diagnostic_id") == "DIAG-SECURE-CHANNEL")
    assert "is broken" in sc.output and "ERROR_NO_LOGON_SERVERS" not in sc.output


def test_healthy_server_has_no_findings(platform):
    inv = InvestigationService(platform, mode="sync").start("web-portal02", None, "alice")
    assert inv.status == InvestigationStatus.COMPLETED
    assert inv.conclusion.root_causes == [] and inv.proposals == []


# --- guardrails against a misbehaving model -------------------------------------------


class Script(AgentDriver):
    """Replays a fixed list of turns; records what it was sent."""

    name = "test-driver"

    def __init__(self, turns):
        self.turns = list(turns)
        self.sent = []

    def _next(self):
        calls = self.turns.pop(0) if self.turns else []
        return AgentTurn(text="thinking out loud", calls=[ToolCall(f"c{i}-{len(self.sent)}", n, a) for i, (n, a) in enumerate(calls)], stop_reason="tool_use" if calls else "end_turn")

    def start(self, system, briefing, tools):
        self.sent.append(("start", briefing))
        return self._next()

    def respond(self, results, note=None):
        self.sent.append((results, note))
        return self._next()


def run_with(service, monkeypatch, driver, server="app-payroll01"):
    monkeypatch.setattr(service, "_driver", lambda inv: driver)
    return service.start(server, "why?", "alice")


def test_tool_inputs_are_validated(service, monkeypatch):
    driver = Script([
        [("delete_server", {}), ("run_diagnostic", {"diagnostic_id": "DIAG-SERVICE", "parameters": [{"name": "ServiceName", "value": "x'; Remove-Item C:\\ -Recurse #"}]}),
         ("run_diagnostic", {"diagnostic_id": "DIAG-FORMAT-DISK", "parameters": []}), ("get_configuration", {"role": "target", "section": "secrets", "name_filter": None})],
        [("propose_remediation", {"runbook_id": "RB-DNS-SET-SERVERS", "parameters": [{"name": "InterfaceAlias", "value": "Ethernet"}, {"name": "DnsServers", "value": "1.1.1.1; calc"}], "rationale": "r", "addresses_root_cause": "dns"})],
        [("finish_investigation", {"summary": "s", "root_causes": [{"title": "made up", "explanation": "x", "confidence": 0.99, "evidence_refs": ["S99", "KB:INC-9999"]}], "next_checks": []})],
    ])
    inv = run_with(service, monkeypatch, driver)
    assert inv.status == InvestigationStatus.COMPLETED
    errors = [s for s in inv.steps if s.is_error]
    assert len(errors) == 4
    assert inv.budget.diagnostics == 0, "rejected diagnostics must not consume budget or run"
    assert inv.proposals[0].executable is False
    rc = inv.conclusion.root_causes[0]
    assert rc.evidence_refs == [] and rc.confidence <= 0.3
    assert any("never observed" in w for w in inv.warnings)
    # errors are returned to the model as is_error tool results
    first_results, _ = driver.sent[1]
    assert sum(1 for r in first_results if r["is_error"]) == 4


def test_diagnostic_budget_enforced(service, monkeypatch):
    diag = ("run_diagnostic", {"diagnostic_id": "DIAG-TIME", "parameters": []})
    driver = Script([[diag, diag, diag, diag, diag]])
    inv = run_with(service, monkeypatch, driver)
    assert inv.budget.diagnostics == 3
    assert sum(1 for s in inv.steps if s.tool == "run_diagnostic" and s.is_error) == 2


def test_turn_budget_forces_conclusion(service, monkeypatch):
    looping = [[("get_validation_report", {})]] * 20
    driver = Script(looping)
    inv = run_with(service, monkeypatch, driver)
    assert inv.status == InvestigationStatus.BUDGET_EXHAUSTED
    assert inv.budget.turns <= service.max_turns + 1
    assert any(note and "finish_investigation" in note for _, note in driver.sent[1:])


def test_nudges_when_model_stops_without_finishing(service, monkeypatch):
    driver = Script([[("get_validation_report", {})], [], [("finish_investigation", {"summary": "done", "root_causes": [], "next_checks": []})]])
    inv = run_with(service, monkeypatch, driver)
    assert inv.status == InvestigationStatus.COMPLETED
    assert any(note and "finish_investigation" in note for _, note in driver.sent)


class Boom(Script):
    def respond(self, results, note=None):
        raise UpstreamError("throttled")


def test_upstream_failure_is_recorded(service, monkeypatch):
    inv = run_with(service, monkeypatch, Boom([[("get_validation_report", {})]]))
    assert inv.status == InvestigationStatus.FAILED and "throttled" in inv.error
    assert inv.steps and inv.finished_at


# --- static safety properties --------------------------------------------------------


def test_all_diagnostics_are_read_only():
    for d in DIAGNOSTICS.values():
        script = re.sub(r"\{\{\w+\}\}", "x", d.script)
        assert assess_command(script).classification == "read_only", d.id
        assert d.ssm_document.startswith("MA-Diag-")


def test_tool_schemas_are_strict():
    def check(schema, path):
        if schema.get("type") == "object":
            assert schema.get("additionalProperties") is False, path
            assert set(schema.get("required", [])) == set(schema.get("properties", {})), path
            for k, v in schema.get("properties", {}).items():
                check(v, f"{path}.{k}")
        if schema.get("type") == "array":
            check(schema["items"], path + "[]")

    for t in tool_definitions():
        assert t["strict"] is True
        check(t["input_schema"], t["name"])


# --- Bedrock driver message protocol ------------------------------------------------------


def test_bedrock_driver_keeps_history_append_only():
    thinking = SimpleNamespace(type="thinking", thinking="", signature="sig")
    tool_use = SimpleNamespace(type="tool_use", id="toolu_1", name="get_validation_report", input={})
    text = SimpleNamespace(type="text", text="Checking validation first.")
    responses = [
        SimpleNamespace(content=[thinking, text, tool_use], stop_reason="tool_use", usage=SimpleNamespace(input_tokens=10, output_tokens=5)),
        SimpleNamespace(content=[SimpleNamespace(type="text", text="done")], stop_reason="end_turn", usage=SimpleNamespace(input_tokens=20, output_tokens=2)),
    ]
    sent = []

    def create(**kwargs):
        sent.append(kwargs)
        return responses[len(sent) - 1]

    d = object.__new__(BedrockAgentDriver)
    d.client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(create=create)))
    d.state = SimpleNamespace(__enter__=lambda s: s, __exit__=lambda *a: False)
    d.state = _NullCtx()
    d.model_id, d.effort, d.max_tokens, d.name = "anthropic.claude-opus-5-5", "high", 1000, "bedrock-agent:test"

    turn = d.start("sys", "brief", [{"name": "x"}])
    assert turn.calls[0].name == "get_validation_report" and turn.text == "Checking validation first."
    assert sent[0]["thinking"] == {"type": "adaptive"} and "tool_choice" not in sent[0]
    d.respond([{"tool_use_id": "toolu_1", "content": "[S1] ok", "is_error": False}], "note")
    msgs = sent[1]["messages"]
    assert msgs[1] == {"role": "assistant", "content": [thinking, text, tool_use]}  # unchanged, thinking included
    assert msgs[2]["content"][0] == {"type": "tool_result", "tool_use_id": "toolu_1", "content": "[S1] ok"}
    assert msgs[2]["content"][1] == {"type": "text", "text": "note"}


class _NullCtx:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


# --- API --------------------------------------------------------------------------------


def test_investigation_api(platform, monkeypatch):
    from fastapi.testclient import TestClient

    from assurance.api import app as app_module

    platform.investigations.mode = "sync"
    application = app_module.create_app()
    application.dependency_overrides[app_module.get_platform] = lambda: platform
    client = TestClient(application)
    res = client.post("/api/servers/sql-report01/investigations", json={"question": "Why is SQL Agent down?"}, headers={"x-user": "alice"})
    assert res.status_code == 202
    inv = client.get(f"/api/investigations/{res.json()['id']}").json()
    assert inv["status"] == "completed" and inv["requested_by"] == "alice"
    assert "clock skew" in inv["conclusion"]["root_causes"][0]["title"].lower()
    assert client.get("/api/servers/sql-report01/investigations").json()[0]["id"] == inv["id"]
    assert len(client.get("/api/diagnostics").json()) == len(DIAGNOSTICS)
