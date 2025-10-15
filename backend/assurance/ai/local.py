"""Offline reasoner used in local/demo mode and as a fallback when Bedrock is unavailable.

It correlates deterministic findings and Windows event ids with a library of known
Windows-on-EC2 failure signatures and with historical incidents from the knowledge base.
It produces the same structured output as the Bedrock reasoner so the rest of the
pipeline (evidence validation, policy checks, UI) is exercised identically.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .base import Reasoner
from .context import TroubleshootingContext
from .schema import AnalysisDraft, DraftAction, DraftParameter, DraftRootCause

DEFAULT_DOMAIN_SECRET = "migration/domain-repair-credential"
DEFAULT_SERVICE_SECRET_PREFIX = "migration/service-accounts/"


@dataclass
class Signature:
    id: str
    title: str
    explanation: str
    findings: set[str] = field(default_factory=set)
    events: set[int] = field(default_factory=set)
    message_patterns: tuple[str, ...] = ()
    actions: tuple[str, ...] = ()  # action builder names
    explains: frozenset[str] = frozenset()  # signatures this one causes downstream


SIGNATURES = [
    Signature(
        "SIG-SECURE-CHANNEL",
        "Computer account password out of sync with Active Directory",
        "The instance cannot establish a secure channel with a domain controller. After a "
        "rehost this almost always means the machine account password in AD was rotated by "
        "the still-running source server (or a test launch) after the replication point, so "
        "the replica presents a stale password. Logons with domain accounts, Kerberos and GPO "
        "processing then fail, which cascades into services that run as domain accounts.",
        findings={"VAL-ID-002", "VAL-ID-003"},
        events={5719, 3210, 5722, 4, 1053},
        message_patterns=(r"secure session", r"trust relationship", r"KRB_AP_ERR_MODIFIED", r"could not authenticate"),
        actions=("diag_secure_channel", "rb_secure_channel", "manual_source_shutdown"),
        explains=frozenset({"SIG-SVC-LOGON"}),
    ),
    Signature(
        "SIG-DNS",
        "Instance is using resolvers that cannot answer internal zones",
        "Internal names that resolved on-premises no longer resolve. The adapter is pointed "
        "at resolvers that do not forward the AD-integrated zones (typically the VPC "
        "AmazonProvidedDNS after DHCP, or on-premises IPs that are not routable from the VPC). "
        "Domain controller discovery, Kerberos and application connection strings by name "
        "all depend on this.",
        findings={"VAL-DNS-001"},
        events={1014, 5719, 1129, 1055, 8015},
        message_patterns=(r"name resolution", r"timed out after none of the configured DNS servers", r"could not be resolved"),
        actions=("diag_dns", "rb_dns", "aws_resolver"),
        explains=frozenset({"SIG-SECURE-CHANNEL", "SIG-SVC-LOGON", "SIG-NETWORK", "SIG-TIME"}),
    ),
    Signature(
        "SIG-SVC-LOGON",
        "Service cannot log on with its configured account",
        "A service that ran on-premises fails to start with a logon failure. The account's "
        "password, its 'Log on as a service' right, or domain reachability for the account "
        "is the cause, not the application binaries.",
        findings={"VAL-SVC-001"},
        events={7000, 7038, 7041},
        message_patterns=(r"logon failure", r"unknown user name or bad password", r"log on as a service", r"1069"),
        actions=("diag_service", "rb_service_account", "rb_service_restart"),
    ),
    Signature(
        "SIG-SVC-CRASH",
        "Application service starts then terminates",
        "The service starts but the process exits. Application event log entries show the "
        "process failing on a dependency (database, file share, licence server) rather than "
        "on authentication.",
        findings={"VAL-SVC-001"},
        events={7031, 7034, 7023, 7024, 1000, 1026},
        message_patterns=(r"terminated unexpectedly", r"network-related", r"SqlException", r"connection.*refused"),
        actions=("diag_service", "diag_connection_strings", "rb_service_restart"),
    ),
    Signature(
        "SIG-TIME",
        "Clock skew breaks Kerberos",
        "The instance clock has drifted beyond the 5 minute Kerberos tolerance. The instance "
        "is syncing from a source other than the domain hierarchy (e.g. the Amazon Time Sync "
        "Service directly or a local CMOS clock), while the domain follows a different source.",
        findings={"VAL-ID-004"},
        events={129, 36, 24, 50},
        message_patterns=(r"KRB_AP_ERR_SKEW", r"time difference", r"time provider"),
        actions=("diag_time", "rb_time"),
        explains=frozenset({"SIG-SVC-LOGON", "SIG-SECURE-CHANNEL"}),
    ),
    Signature(
        "SIG-NETWORK",
        "Network path to a dependency is blocked",
        "A dependency that was reachable on-premises is not reachable from the VPC. Security "
        "group egress, network ACLs, missing routes to on-premises (Transit Gateway, Direct "
        "Connect, VPN) or the dependency's own firewall allow-list of source IPs are the usual "
        "causes. IP-based allow-lists on the dependency side are frequently missed because "
        "the server's IP changed.",
        findings={"VAL-NET-001"},
        events=set(),
        actions=("diag_network", "aws_network"),
    ),
    Signature(
        "SIG-PERF",
        "Instance or volume under-provisioned relative to the source",
        "CPU, memory or disk latency is materially worse than the on-premises baseline. Check "
        "the instance family and size, EBS volume type (gp3 baseline 3,000 IOPS / 125 MB/s) and "
        "that ENA/NVMe drivers are current.",
        findings={"VAL-PERF-001"},
        events={153, 2004},
        actions=("diag_perf", "aws_rightsizing"),
    ),
]


def _failed_services(ctx: TroubleshootingContext) -> list[str]:
    names = []
    if ctx.comparison:
        for f in ctx.comparison.findings:
            if f.rule_id == "VAL-SVC-001":
                for e in f.evidence:
                    if e.ref.startswith("services."):
                        names.append(e.ref.split(".", 1)[1])
    return names


def _service_account(ctx: TroubleshootingContext, service: str) -> str | None:
    if ctx.target:
        for s in ctx.target.services:
            if s.name.lower() == service.lower():
                return s.account
    return None


def _primary_adapter(ctx: TroubleshootingContext) -> str:
    if ctx.target and ctx.target.network.adapters:
        return ctx.target.network.adapters[0].name
    return "Ethernet"


def _build_actions(name: str, ctx: TroubleshootingContext) -> list[DraftAction]:
    services = _failed_services(ctx)
    if name == "diag_secure_channel":
        return [DraftAction(title="Confirm secure channel state", type="powershell", rationale="Read-only confirmation before changing anything.", command="Test-ComputerSecureChannel -Verbose; nltest /sc_verify:" + ((ctx.target.identity.domain if ctx.target else None) or "corp.example.com"), risk="low")]
    if name == "rb_secure_channel":
        return [DraftAction(title="Repair the secure channel", type="runbook", runbook_id="RB-SECURE-CHANNEL-REPAIR", parameters=[DraftParameter(name="SecretId", value=DEFAULT_DOMAIN_SECRET)], rationale="Resets the machine account password against a DC using a credential held in Secrets Manager.", risk="medium")]
    if name == "manual_source_shutdown":
        return [DraftAction(title="Ensure the on-premises source stays powered off", type="manual", rationale="If the source is powered on it will rotate the machine password again and break the replica.", risk="low")]
    if name == "diag_dns":
        return [DraftAction(title="Check resolvers and DC discovery", type="powershell", rationale="Shows which resolvers are used and whether DC SRV records resolve.", command="Get-DnsClientServerAddress -AddressFamily IPv4; Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs." + ((ctx.target.identity.domain if ctx.target else None) or "corp.example.com"), risk="low")]
    if name == "rb_dns":
        servers = (ctx.source.dns.servers if ctx.source else [])[:2] or ["10.0.0.2"]
        return [DraftAction(title="Point the adapter at the domain resolvers", type="runbook", runbook_id="RB-DNS-SET-SERVERS", parameters=[DraftParameter(name="InterfaceAlias", value=_primary_adapter(ctx)), DraftParameter(name="DnsServers", value=",".join(servers))], rationale="Restores the resolvers used on-premises (domain controllers). Confirm they are routable from the VPC first.", risk="medium")]
    if name == "aws_resolver":
        return [DraftAction(title="Forward the AD zone with Route 53 Resolver", type="aws_config", rationale="A durable fix: instances keep AmazonProvidedDNS and the internal zone is forwarded to the domain controllers.", command="aws route53resolver create-resolver-rule --rule-type FORWARD --domain-name <ad-domain> --resolver-endpoint-id <outbound-endpoint> --target-ips Ip=<dc1>,Port=53 Ip=<dc2>,Port=53 && aws route53resolver associate-resolver-rule --resolver-rule-id <rule> --vpc-id <vpc>", risk="medium")]
    if name == "diag_service":
        if not services:
            return []
        svc = services[0]
        return [DraftAction(title=f"Inspect {svc} configuration and recent SCM events", type="powershell", rationale="Shows the logon account, start mode and the exact Service Control Manager error.", command=f"Get-CimInstance Win32_Service -Filter \"Name='{svc}'\" | Select-Object Name,State,StartMode,StartName,ExitCode; Get-WinEvent -FilterHashtable @{{LogName='System'; ProviderName='Service Control Manager'; StartTime=(Get-Date).AddHours(-24)}} -MaxEvents 20", risk="low")]
    if name == "rb_service_account":
        out = []
        for svc in services:
            account = _service_account(ctx, svc) or ""
            if not account or account.lower().startswith(("localsystem", "nt authority")):
                continue
            secret = DEFAULT_SERVICE_SECRET_PREFIX + account.split("\\")[-1].lower()
            out.append(DraftAction(title=f"Re-apply credentials for {svc} ({account})", type="runbook", runbook_id="RB-SERVICE-ACCOUNT-RESET", parameters=[DraftParameter(name="ServiceName", value=svc), DraftParameter(name="SecretId", value=secret)], rationale="Re-applies the stored password and logon right, then restarts the service.", risk="medium"))
        return out
    if name == "rb_service_restart":
        return [DraftAction(title=f"Restart {svc}", type="runbook", runbook_id="RB-SERVICE-RESTART", parameters=[DraftParameter(name="ServiceName", value=svc)], rationale="After the underlying cause is fixed, start the service and verify it stays running.", risk="low") for svc in services[:3]]
    if name == "diag_connection_strings":
        return [DraftAction(title="Find hard-coded addresses in application configuration", type="powershell", rationale="Connection strings with on-premises IPs are a common cause of post-migration crashes.", command="Get-ChildItem 'C:\\Program Files','D:\\Apps' -Recurse -Include *.config,*.json,*.ini -ErrorAction SilentlyContinue | Select-String -Pattern '\\b10\\.\\d+\\.\\d+\\.\\d+\\b|Data Source=' | Select-Object Path,LineNumber,Line -First 50", risk="low")]
    if name == "diag_time":
        return [DraftAction(title="Show time source and offset", type="powershell", rationale="Confirms the configured source and current skew.", command="w32tm /query /status; w32tm /query /source; w32tm /stripchart /computer:" + ((ctx.target.identity.domain_controller if ctx.target else None) or "dc01") + " /samples:3 /dataonly", risk="low")]
    if name == "rb_time":
        return [DraftAction(title="Resync time with the domain hierarchy", type="runbook", runbook_id="RB-TIME-RESYNC", rationale="Members must follow the domain hierarchy; only the PDC emulator should use 169.254.169.123.", risk="low")]
    if name == "diag_network":
        targets = []
        if ctx.comparison:
            for f in ctx.comparison.findings:
                if f.rule_id == "VAL-NET-001":
                    targets = [e.ref.split(".", 1)[1] for e in f.evidence if e.ref.startswith("conn.")]
        cmds = "; ".join(f"Test-NetConnection {t.split(':')[0]} -Port {t.split(':')[1]}" for t in targets[:4]) or "Test-NetConnection <host> -Port <port>"
        return [DraftAction(title="Probe failing dependencies from the instance", type="powershell", rationale="Separates DNS, routing and port filtering failures.", command=cmds, risk="low")]
    if name == "aws_network":
        return [DraftAction(title="Check security group egress, NACLs and routes to on-premises", type="aws_config", rationale="Use VPC Reachability Analyzer from the instance ENI to the dependency to identify the blocking hop; also update IP allow-lists on the dependency for the new instance IP.", command="aws ec2 create-network-insights-path --source <instance-eni> --destination-ip <dependency-ip> --destination-port <port> --protocol tcp && aws ec2 start-network-insights-analysis --network-insights-path-id <path-id>", risk="low")]
    if name == "diag_perf":
        return [DraftAction(title="Capture performance counters", type="powershell", rationale="Confirms whether CPU, memory or disk is the constraint.", command="Get-Counter '\\Processor(_Total)\\% Processor Time','\\Memory\\Available MBytes','\\PhysicalDisk(_Total)\\Avg. Disk sec/Transfer' -SampleInterval 5 -MaxSamples 12", risk="low")]
    if name == "aws_rightsizing":
        return [DraftAction(title="Right-size the instance and EBS volumes", type="aws_config", rationale="Match or exceed the source capacity; move to gp3 with provisioned IOPS/throughput if disk latency regressed.", command="aws ec2 modify-volume --volume-id <vol> --volume-type gp3 --iops 6000 --throughput 250", risk="medium")]
    return []


class LocalReasoner(Reasoner):
    name = "local-heuristic"

    def analyse(self, ctx: TroubleshootingContext) -> AnalysisDraft:
        rules = set(ctx.finding_rules)
        events = {e.event_id: e for e in (ctx.target.event_logs if ctx.target else [])}
        messages = " ".join(e.message for e in events.values())
        source_events = {e.event_id for e in (ctx.source.event_logs if ctx.source else [])}

        matched: list[tuple] = []
        for sig in SIGNATURES:
            matched_rules = rules & sig.findings
            matched_events = [eid for eid in sig.events if eid in events and eid not in source_events]
            matched_msgs = [p for p in sig.message_patterns if re.search(p, messages, re.IGNORECASE)]
            if not (matched_rules or matched_events):
                continue
            if sig.id == "SIG-SECURE-CHANNEL" and not ("VAL-ID-002" in matched_rules or {5719, 3210} & set(matched_events)):
                continue
            if sig.id == "SIG-SVC-LOGON" and not matched_msgs:
                continue
            if sig.id == "SIG-SVC-CRASH" and not (matched_events and matched_msgs):
                continue
            refs = [f"F:{r}" for r in sorted(matched_rules)]
            refs += [f"EVT:{events[eid].source}:{eid}" for eid in matched_events]
            kb = sorted(
                (h for h in ctx.knowledge if _overlap(sig, h)),
                key=lambda h: (_overlap(sig, h), h.score),
                reverse=True,
            )
            refs += [f"KB:{h.incident_id}" for h in kb[:2]]
            confidence = 0.25 + 0.12 * len(matched_rules) + 0.06 * min(len(matched_events), 3) + 0.04 * min(len(matched_msgs), 2)
            if kb:
                confidence += 0.2 * kb[0].score + (0.05 if kb[0].verified else 0)
            explanation = sig.explanation
            if kb:
                explanation += f" Historical incident {kb[0].incident_id} ({kb[0].title}) showed the same pattern and was resolved by: {kb[0].resolution}"
            matched.append((sig, min(confidence, 0.92), explanation, refs, [h.incident_id for h in kb[:2]]))

        # Causal ordering: a cause that explains another is the root; the explained one is
        # reported as a downstream consequence with reduced independent confidence.
        ids = {m[0].id for m in matched}
        parents = {m[0].id: [o[0] for o in matched if m[0].id in o[0].explains] for m in matched}
        roots = [m for m in matched if not parents[m[0].id]]
        consequences = [m for m in matched if parents[m[0].id]]
        roots.sort(key=lambda m: m[1], reverse=True)
        depth = {m[0].id: _depth(m[0].id, parents, ids) for m in consequences}
        consequences.sort(key=lambda m: (depth[m[0].id], -m[1]))

        root_causes: list[DraftRootCause] = []
        ordered: list[Signature] = []
        for sig, conf, explanation, refs, incidents in roots:
            root_causes.append(DraftRootCause(title=sig.title, explanation=explanation, confidence=round(conf, 2), evidence_refs=refs, related_incident_ids=incidents))
            ordered.append(sig)
        for sig, conf, explanation, refs, incidents in consequences:
            parent = min(parents[sig.id], key=lambda p: depth.get(p.id, 0))
            root_causes.append(
                DraftRootCause(
                    title=f"{sig.title} (downstream of: {parent.title.lower()})",
                    explanation=f"Likely a consequence of '{parent.title}'. Re-validate after fixing that first. " + explanation,
                    confidence=round(conf * 0.6, 2),
                    evidence_refs=refs,
                    related_incident_ids=incidents,
                )
            )
            ordered.append(sig)

        actions: list[DraftAction] = []
        seen: set[tuple] = set()
        for sig in ordered:
            for builder in sig.actions:
                for action in _build_actions(builder, ctx):
                    key = (action.type, action.runbook_id, action.title)
                    if key not in seen:
                        seen.add(key)
                        actions.append(action)

        if not root_causes:
            for h in ctx.knowledge[:2]:
                root_causes.append(DraftRootCause(title=f"Similar to {h.incident_id}: {h.title}", explanation=f"No known signature matched directly. The closest historical incident was caused by: {h.root_cause}", confidence=round(min(0.6, h.score * 0.7), 2), evidence_refs=[f"KB:{h.incident_id}"], related_incident_ids=[h.incident_id]))

        if root_causes:
            summary = f"Most probable cause: {root_causes[0].title.lower()} (confidence {root_causes[0].confidence:.0%})."
            if len(root_causes) > 1:
                summary += f" {len(root_causes) - 1} contributing cause(s) identified; fix them in the order listed."
        else:
            summary = "No migration-related failure pattern was found in the collected evidence."
        return AnalysisDraft(summary=summary, root_causes=root_causes, actions=actions)


def _overlap(sig: Signature, hit) -> int:
    return len(sig.findings & set(_rules_of(hit))) + len(sig.events & set(_events_of(hit)))


def _depth(sig_id: str, parents: dict, ids: set, seen: frozenset = frozenset()) -> int:
    ps = [p.id for p in parents.get(sig_id, []) if p.id in ids and p.id not in seen]
    return 0 if not ps else 1 + max(_depth(p, parents, ids, seen | {sig_id}) for p in ps)


def _rules_of(hit) -> list[str]:
    m = re.search(r"Findings: (.*)", hit.content)
    return [x.strip() for x in m.group(1).split(",")] if m else []


def _events_of(hit) -> list[int]:
    m = re.search(r"Event IDs: (.*)", hit.content)
    return [int(x) for x in re.findall(r"\d+", m.group(1))] if m else []
