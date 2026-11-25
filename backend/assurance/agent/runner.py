"""Runs catalogued diagnostics: simulated from the latest target baseline, or live via SSM."""

from __future__ import annotations

from ..models import BaselineRole
from ..remediation.executor import SsmExecutor
from ..remediation.policy import assess_command
from .diagnostics import Diagnostic


def _render(diag: Diagnostic, params: dict[str, str]) -> str:
    script = diag.script
    for k, v in params.items():
        script = script.replace("{{" + k + "}}", v.replace("'", "''"))
    return script


class SimulatedDiagnosticRunner:
    name = "simulated"

    def __init__(self, repo):
        self.repo = repo

    def run(self, server_id: str, diag: Diagnostic, params: dict[str, str]) -> tuple[bool, str]:
        b = self.repo.get_baseline(server_id, BaselineRole.TARGET)
        if b is None:
            return False, "No migrated target instance: diagnostics run on the EC2 target only."
        script = _render(diag, params)
        return True, f"[simulated SSM {diag.ssm_document} on {b.server.instance_id or 'instance'}]\nPS> " + script.replace("\n", "\nPS> ") + "\n\n" + diag.simulate(b, params)


class SsmDiagnosticRunner:
    name = "ssm"

    def __init__(self, repo, region: str | None, output_bucket: str | None):
        self.repo = repo
        self.ssm = SsmExecutor(region, output_bucket, wait_seconds=60)

    def run(self, server_id: str, diag: Diagnostic, params: dict[str, str]) -> tuple[bool, str]:
        server = self.repo.get_server(server_id)
        if not server or not server.target_instance_id:
            return False, "Server has no target EC2 instance id; cannot run live diagnostics."
        script = _render(diag, params)
        if assess_command(script).classification != "read_only":  # defence in depth
            return False, "Diagnostic blocked: script is not classified read-only."
        result = self.ssm.execute(server_id, server.target_instance_id, diag, params, script, f"investigation {diag.id}")
        if result.status == "in_progress":
            return False, f"Diagnostic still running after 60s (command {result.command_id}); try a different check."
        return result.status == "succeeded", result.output or "(no output)"


def build_diagnostic_runner(settings, repo):
    if settings.executor_backend == "ssm":
        return SsmDiagnosticRunner(repo, settings.aws_region, settings.ssm_output_bucket)
    return SimulatedDiagnosticRunner(repo)
