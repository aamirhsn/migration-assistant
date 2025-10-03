"""Runbook executors.

``SsmExecutor`` runs the runbook's SSM Command document on the EC2 instance. The platform's
Lambda role may only call ``ssm:SendCommand`` for documents named ``MA-*`` and for instances
tagged ``MigrationAssurance=managed`` (see infra/template.yaml), so even a compromised
caller cannot run arbitrary documents or touch untagged instances.

``SimulatedExecutor`` is the local/demo stand-in. It applies the documented effect of each
runbook to the latest target baseline – including realistic failure when a prerequisite is
not met (e.g. restarting a service whose domain account cannot authenticate) – so the
post-remediation validation loop can be demonstrated end to end.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone

from ..errors import UpstreamError, ValidationFailed
from ..logs import get_logger
from ..models import BaselineRole, ServerBaseline
from ..storage import Repository
from .catalog import Runbook

log = get_logger(__name__)


@dataclass
class ExecutionResult:
    status: str  # succeeded | failed | in_progress
    output: str
    command_id: str | None = None


class Executor(ABC):
    name = "abstract"

    @abstractmethod
    def execute(self, server_id: str, instance_id: str | None, runbook: Runbook, params: dict[str, str], script: str, comment: str) -> ExecutionResult: ...

    def poll(self, command_id: str, instance_id: str) -> ExecutionResult:
        raise NotImplementedError


class SsmExecutor(Executor):
    name = "ssm"
    TERMINAL = {"Success", "Failed", "Cancelled", "TimedOut", "Cancelling"}

    def __init__(self, region: str | None, output_bucket: str | None, wait_seconds: int = 90):
        import boto3

        self.ssm = boto3.session.Session(region_name=region).client("ssm")
        self.output_bucket = output_bucket
        self.wait_seconds = wait_seconds

    def execute(self, server_id, instance_id, runbook, params, script, comment) -> ExecutionResult:
        from botocore.exceptions import BotoCoreError, ClientError

        if not instance_id:
            raise ValidationFailed(f"Server {server_id} has no target EC2 instance id")
        kwargs = {
            "InstanceIds": [instance_id],
            "DocumentName": runbook.ssm_document,
            "Parameters": {k: [v] for k, v in params.items()},
            "Comment": comment[:100],
            "TimeoutSeconds": 600,
            "CloudWatchOutputConfig": {"CloudWatchOutputEnabled": True, "CloudWatchLogGroupName": "/migration-assurance/remediation"},
        }
        if self.output_bucket:
            kwargs["OutputS3BucketName"] = self.output_bucket
            kwargs["OutputS3KeyPrefix"] = f"remediation/{server_id}/"
        try:
            command_id = self.ssm.send_command(**kwargs)["Command"]["CommandId"]
        except (ClientError, BotoCoreError) as exc:
            log.error("ssm_send_command_failed", extra={"server_id": server_id, "runbook": runbook.id, "error": str(exc)})
            raise UpstreamError("SSM SendCommand failed") from exc
        log.info("ssm_command_sent", extra={"server_id": server_id, "runbook": runbook.id, "command_id": command_id})

        deadline = time.monotonic() + self.wait_seconds
        result = ExecutionResult("in_progress", "", command_id)
        time.sleep(2)
        while time.monotonic() < deadline:
            result = self.poll(command_id, instance_id)
            if result.status != "in_progress":
                break
            time.sleep(3)
        return result

    def poll(self, command_id: str, instance_id: str) -> ExecutionResult:
        from botocore.exceptions import ClientError

        try:
            inv = self.ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InvocationDoesNotExist":
                return ExecutionResult("in_progress", "", command_id)
            raise UpstreamError("SSM GetCommandInvocation failed") from exc
        status = inv["Status"]
        output = (inv.get("StandardOutputContent") or "") + ("\n" + inv["StandardErrorContent"] if inv.get("StandardErrorContent") else "")
        if status not in self.TERMINAL:
            return ExecutionResult("in_progress", output, command_id)
        return ExecutionResult("succeeded" if status == "Success" else "failed", output.strip(), command_id)


class SimulatedExecutor(Executor):
    name = "simulated"

    def __init__(self, repo: Repository):
        self.repo = repo

    def execute(self, server_id, instance_id, runbook, params, script, comment) -> ExecutionResult:
        target = self.repo.get_baseline(server_id, BaselineRole.TARGET)
        if target is None:
            raise ValidationFailed(f"Server {server_id} has no target baseline to remediate")
        source = self.repo.get_baseline(server_id, BaselineRole.SOURCE)
        b = target.model_copy(deep=True)
        ok, message = self._apply(runbook.id, params, b, source)
        cmd_id = f"sim-{int(time.time() * 1000)}"
        if ok:
            b.collected_at = datetime.now(timezone.utc)
            b.collector_version = (b.collector_version or "") + "+post-remediation"
            self.repo.put_baseline(server_id, b)
        header = f"[simulated SSM] {runbook.ssm_document} on {instance_id or 'instance'}\nPS> " + script.replace("\n", "\nPS> ")
        return ExecutionResult("succeeded" if ok else "failed", f"{header}\n\n{message}", cmd_id)

    # --- simulation helpers -----------------------------------------------------------

    @staticmethod
    def _dns_ok(b: ServerBaseline) -> bool:
        return all(t.resolved for t in b.dns.resolution_tests)

    @staticmethod
    def _domain_ok(b: ServerBaseline) -> bool:
        skew = abs(b.identity.time_skew_seconds or 0)
        return SimulatedExecutor._dns_ok(b) and b.identity.secure_channel_ok is not False and skew <= 300

    @staticmethod
    def _drop_events(b: ServerBaseline, ids: set[int]) -> None:
        b.event_logs = [e for e in b.event_logs if e.event_id not in ids]

    def _apply(self, runbook_id: str, p: dict[str, str], b: ServerBaseline, source: ServerBaseline | None) -> tuple[bool, str]:
        if runbook_id == "RB-DNS-SET-SERVERS":
            servers = p["DnsServers"].split(",")
            for a in b.network.adapters:
                if a.name == p["InterfaceAlias"]:
                    a.dns_servers = servers
            b.dns.servers = servers
            reachable = source is None or set(servers) <= set(source.dns.servers) | {"10.20.0.2"}
            if not reachable:
                return False, f"Resolvers {servers} did not answer queries for the internal zone."
            for t in b.dns.resolution_tests:
                t.resolved = True
                if not t.addresses:
                    match = next((s for s in (source.dns.resolution_tests if source else []) if s.name == t.name), None)
                    t.addresses = match.addresses if match else ["10.20.1.10"]
            if source:
                b.dns.search_suffixes = list(source.dns.search_suffixes)
            for t in b.network.connectivity_tests:
                if t.purpose and "name" in t.purpose.lower():
                    t.success = True
            self._drop_events(b, {1014, 8015})
            return True, f"DNS servers set to {', '.join(servers)}; host record re-registered."
        if runbook_id == "RB-DNS-FLUSH-REGISTER":
            return True, "Resolver cache cleared; registration requested."
        if runbook_id == "RB-TIME-RESYNC":
            if not self._dns_ok(b):
                return False, "w32tm: The computer did not resync because no time data was available (domain hierarchy not reachable)."
            b.identity.time_skew_seconds = 0.4
            b.identity.time_source = b.identity.domain_controller or (source.identity.time_source if source else "DC")
            self._drop_events(b, {129, 36, 24, 50})
            return True, f"Time source: {b.identity.time_source}; offset 0.0004s."
        if runbook_id == "RB-SECURE-CHANNEL-REPAIR":
            if not self._dns_ok(b):
                return False, "Test-ComputerSecureChannel: Cannot find a domain controller (DNS resolution of _ldap._tcp.dc._msdcs failed)."
            if abs(b.identity.time_skew_seconds or 0) > 300:
                return False, "Kerberos error KRB_AP_ERR_SKEW while resetting machine password."
            b.identity.secure_channel_ok = True
            b.identity.kerberos_tgt_ok = True
            self._drop_events(b, {5719, 3210, 5722, 4, 1053, 1129, 40960, 40961})
            return True, '{"secure_channel_ok": true}'
        if runbook_id in {"RB-SERVICE-RESTART", "RB-SERVICE-ACCOUNT-RESET"}:
            name = p["ServiceName"]
            svc = next((s for s in b.services if s.name.lower() == name.lower()), None)
            if svc is None:
                return False, f"Cannot find any service with service name '{name}'."
            domain_account = bool(svc.account and "\\" in svc.account and not svc.account.lower().startswith("nt authority"))
            if domain_account and not self._domain_ok(b):
                return False, f"Start-Service: Service '{name}' cannot be started: The service did not start due to a logon failure (1069)."
            blocked = [t for t in b.network.connectivity_tests if not t.success]
            if runbook_id == "RB-SERVICE-RESTART" and blocked and any(name.lower() in (t.purpose or "").lower() for t in blocked):
                return False, f"Service '{name}' started then stopped: dependency {blocked[0].target}:{blocked[0].port} unreachable."
            svc.status = "Running"
            if source:
                for port in source.network.listening_ports:
                    if port.process and name.lower() in port.process.lower() and port not in b.network.listening_ports:
                        b.network.listening_ports.append(port)
                for task in b.scheduled_tasks:
                    if task.run_as and svc.account and task.run_as.lower() == svc.account.lower():
                        task.last_result = 0
            self._drop_events(b, {7000, 7038, 7041, 7034, 7031})
            return True, f'{{"Name": "{name}", "Status": "Running"}}'
        if runbook_id == "RB-DISK-CLEANUP":
            for d in b.hardware.disks:
                if d.is_system:
                    d.free_gb = round(min(d.size_gb, d.free_gb + 6.5), 1)
            return True, "Reclaimed 6.5 GB."
        if runbook_id == "RB-COLLECT-BASELINE":
            return True, "Baseline collected."
        return False, f"No simulation defined for {runbook_id}."
