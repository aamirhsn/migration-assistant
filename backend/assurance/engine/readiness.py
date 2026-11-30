"""Pre-migration readiness assessment.

Analyses a *source* baseline and produces an explainable score:

* every rule that fires produces a :class:`Finding` with evidence and a recommendation;
* the score starts at 100 and each finding deducts points by severity (``SEVERITY_POINTS``);
* the deductions are returned line by line in ``score_breakdown`` so a reviewer can see
  exactly why a server scored 64 rather than 80.

This deliberately does not duplicate MGN/MPA: it focuses on Windows operational
configuration that breaks *after* a technically successful replication (identity, DNS,
service accounts, hard-coded addresses, certificates, scheduled jobs).
"""

from __future__ import annotations

import ipaddress
import re
from datetime import timedelta

from ..models import (
    Category,
    Dependency,
    Evidence,
    Finding,
    ReadinessClass,
    ReadinessReport,
    ScoreLine,
    ServerBaseline,
    Severity,
)
from .rules import RuleSet, finding

ENGINE_VERSION = "readiness-1.3.0"

rules = RuleSet()

# Builtin accounts that are fine to carry over as-is.
BUILTIN_ACCOUNTS = {
    "localsystem",
    "nt authority\\system",
    "nt authority\\localservice",
    "nt authority\\local service",
    "nt authority\\networkservice",
    "nt authority\\network service",
    "system",
    "",
}

# Ports mapped to dependency kinds for the dependency summary.
PORT_KINDS = {
    53: "identity",
    88: "identity",
    389: "identity",
    636: "identity",
    3268: "identity",
    445: "file",
    139: "file",
    1433: "database",
    1521: "database",
    3306: "database",
    5432: "database",
    80: "web",
    443: "web",
    8080: "web",
    5671: "messaging",
    5672: "messaging",
    1414: "messaging",
    25: "messaging",
}

EOL_OS = [
    (re.compile(r"2003"), Severity.BLOCKER, "Windows Server 2003"),
    (re.compile(r"2008"), Severity.HIGH, "Windows Server 2008/2008 R2"),
    (re.compile(r"2012"), Severity.MEDIUM, "Windows Server 2012/2012 R2"),
]

LICENSING_SENSITIVE = [
    ("sql server", "Microsoft SQL Server"),
    ("oracle", "Oracle"),
    ("sap", "SAP"),
]


def _ev(ref: str, path: str, observed=None, expected=None, source: str = "source") -> Evidence:
    return Evidence(ref=ref, source=source, path=path, observed=observed, expected=expected)


def _is_private(addr: str) -> bool:
    try:
        return ipaddress.ip_address(addr).is_private
    except ValueError:
        return False


# --- Operating system ----------------------------------------------------------------


@rules.register("OS-001", Category.OPERATING_SYSTEM, "Operating system is end of support")
def os_end_of_support(b: ServerBaseline):
    for pattern, severity, label in EOL_OS:
        if pattern.search(b.os.caption):
            yield finding(
                "OS-001",
                Category.OPERATING_SYSTEM,
                severity,
                f"{label} is out of Microsoft extended support",
                f"{b.os.caption} ({b.os.version}) no longer receives security updates. "
                "Confirm the OS is on the AWS MGN supported list and decide whether to "
                "rehost as-is or upgrade during the migration.",
                "Plan an in-place upgrade or replatform, or document a risk acceptance "
                "and isolate the instance with security groups.",
                [_ev("os.caption", "os.caption", b.os.caption)],
            )
            return


@rules.register("OS-002", Category.OPERATING_SYSTEM, "32-bit operating system")
def os_32bit(b: ServerBaseline):
    if "32" in (b.os.architecture or ""):
        yield finding(
            "OS-002",
            Category.OPERATING_SYSTEM,
            Severity.BLOCKER,
            "32-bit Windows installation",
            "32-bit Windows Server editions have very limited support for rehosting to "
            "EC2 and no supported upgrade path.",
            "Rebuild the workload on a 64-bit Windows Server AMI (replatform).",
            [_ev("os.architecture", "os.architecture", b.os.architecture, "64-bit")],
        )


@rules.register("OS-003", Category.OPERATING_SYSTEM, "Pending reboot detected")
def pending_reboot(b: ServerBaseline):
    if b.os.pending_reboot:
        yield finding(
            "OS-003",
            Category.OPERATING_SYSTEM,
            Severity.MEDIUM,
            "Server has a pending reboot",
            "Pending updates or rename operations will be applied on first boot in AWS, "
            "changing state during cutover and masking real validation failures.",
            "Reboot the source server in a maintenance window before replication starts "
            "and re-collect the baseline.",
            [_ev("os.pending_reboot", "os.pending_reboot", True, False)],
        )


# --- Storage -----------------------------------------------------------------------


@rules.register("STO-001", Category.STORAGE, "Low free space on disks")
def low_disk(b: ServerBaseline):
    for disk in b.hardware.disks:
        if disk.size_gb <= 0:
            continue
        pct = disk.free_gb / disk.size_gb * 100
        if pct < 10 or (disk.is_system and disk.free_gb < 5):
            sev = Severity.HIGH if disk.is_system and disk.free_gb < 2 else Severity.MEDIUM
            yield finding(
                "STO-001",
                Category.STORAGE,
                sev,
                f"Drive {disk.drive} has {pct:.0f}% free ({disk.free_gb:.1f} GB)",
                "Replication agents, Windows Update and the EC2 launch drivers all need "
                "working space. A full system drive is a common cause of failed first boot.",
                "Free space or extend the volume before replication; consider a larger EBS "
                "volume in the MGN launch template.",
                [_ev(f"disk.{disk.drive}", f"hardware.disks[{disk.drive}].free_gb", disk.free_gb)],
                ["RB-DISK-CLEANUP"],
            )


@rules.register("STO-002", Category.STORAGE, "Server hosts file shares")
def file_shares(b: ServerBaseline):
    shares = [s for s in b.shares if not s.name.endswith("$")]
    if shares:
        yield finding(
            "STO-002",
            Category.STORAGE,
            Severity.LOW,
            f"Server publishes {len(shares)} SMB share(s)",
            "Clients map these shares by hostname or IP. They keep working only if the "
            "hostname and DNS record follow the server to AWS.",
            "Inventory share consumers, confirm DNS cutover plan, or evaluate Amazon FSx "
            "for Windows File Server.",
            [_ev(f"share.{s.name}", f"shares[{s.name}]", s.path) for s in shares],
        )


# --- Identity ----------------------------------------------------------------------


@rules.register("ID-001", Category.IDENTITY, "Broken domain secure channel")
def secure_channel(b: ServerBaseline):
    if b.identity.domain_joined and b.identity.secure_channel_ok is False:
        yield finding(
            "ID-001",
            Category.IDENTITY,
            Severity.HIGH,
            "Domain secure channel is broken on the source",
            "The computer account trust with the domain is already failing. It will not "
            "repair itself after migration and causes logon and Kerberos failures.",
            "Run Test-ComputerSecureChannel -Repair with a domain admin before cutover.",
            [_ev("identity.secure_channel", "identity.secure_channel_ok", False, True)],
            ["RB-SECURE-CHANNEL-REPAIR"],
        )


@rules.register("ID-002", Category.IDENTITY, "Time skew exceeds Kerberos tolerance")
def time_skew(b: ServerBaseline):
    skew = b.identity.time_skew_seconds
    if skew is not None and abs(skew) > 120:
        sev = Severity.HIGH if abs(skew) > 300 else Severity.MEDIUM
        yield finding(
            "ID-002",
            Category.IDENTITY,
            sev,
            f"Clock skew of {skew:.0f}s against the domain",
            "Kerberos rejects tickets when skew exceeds 5 minutes (default policy). EC2 "
            "instances default to the Amazon Time Sync Service, which can diverge from a "
            "domain hierarchy that is itself skewed.",
            "Fix the time hierarchy: domain members sync from the DC (NT5DS), the PDC "
            "emulator syncs from 169.254.169.123 once in AWS.",
            [_ev("identity.time_skew", "identity.time_skew_seconds", skew, "<120")],
            ["RB-TIME-RESYNC"],
        )


@rules.register("ID-003", Category.IDENTITY, "Services run as domain user accounts")
def domain_service_accounts(b: ServerBaseline):
    for acct in b.service_accounts:
        if acct.type == "domain":
            yield finding(
                "ID-003",
                Category.IDENTITY,
                Severity.MEDIUM,
                f"Domain account {acct.account} runs {len(acct.used_by)} service(s)/task(s)",
                "Password-based domain accounts are a frequent cause of post-migration "
                "service failures (expired or rotated passwords, logon-as-a-service rights "
                "applied by GPO, SPNs registered to the old host).",
                "Validate the password and rights before cutover; prefer converting to a "
                "group Managed Service Account (gMSA).",
                [_ev(f"account.{acct.account}", "service_accounts", acct.used_by)],
            )


@rules.register("ID-004", Category.IDENTITY, "Kerberos service principal names registered")
def spns(b: ServerBaseline):
    custom = [s for s in b.identity.spns if not s.upper().startswith(("HOST/", "RESTRICTEDKRBHOST/", "TERMSRV/", "WSMAN/"))]
    if custom:
        yield finding(
            "ID-004",
            Category.IDENTITY,
            Severity.LOW,
            f"{len(custom)} custom SPN(s) registered",
            "Application SPNs (HTTP/, MSSQLSvc/) bind Kerberos to a specific host and "
            "account. A hostname or account change during migration causes silent fallback "
            "to NTLM or authentication failure.",
            "Keep the hostname, or re-register the SPNs with setspn after cutover.",
            [_ev("identity.spns", "identity.spns", custom)],
        )


# --- DNS & network -----------------------------------------------------------------


@rules.register("DNS-001", Category.DNS, "Static DNS servers configured")
def static_dns(b: ServerBaseline):
    static = [a for a in b.network.adapters if not a.dhcp_enabled and a.dns_servers]
    if static:
        servers = sorted({s for a in static for s in a.dns_servers})
        yield finding(
            "DNS-001",
            Category.DNS,
            Severity.MEDIUM,
            "Adapter uses static IP and DNS configuration",
            "EC2 assigns addresses via DHCP. Static DNS servers that are on-premises IPs "
            "become unreachable if the VPC is not routed back, breaking name resolution "
            "and domain logon.",
            "Use DHCP options sets or Route 53 Resolver outbound endpoints pointing to the "
            "domain controllers; let MGN post-launch actions reset the adapter.",
            [_ev("dns.servers", "network.adapters[].dns_servers", servers)],
            ["RB-DNS-SET-SERVERS"],
        )


@rules.register("DNS-002", Category.DNS, "Name resolution failures on source")
def dns_failures(b: ServerBaseline):
    failed = [t.name for t in b.dns.resolution_tests if not t.resolved]
    if failed:
        yield finding(
            "DNS-002",
            Category.DNS,
            Severity.MEDIUM,
            f"{len(failed)} dependency name(s) do not resolve on the source",
            "These failures already exist before migration and will otherwise be "
            "misattributed to the migration.",
            "Fix or document the failing records before cutover.",
            [_ev(f"dns.{n}", "dns.resolution_tests", n) for n in failed],
        )


@rules.register("NET-001", Category.NETWORK, "Hosts file overrides")
def hosts_file(b: ServerBaseline):
    entries = [e for e in b.network.hosts_file_entries if e.strip() and not e.strip().startswith("#")]
    if entries:
        yield finding(
            "NET-001",
            Category.NETWORK,
            Severity.MEDIUM,
            f"{len(entries)} static hosts file entr{'y' if len(entries) == 1 else 'ies'}",
            "Hard-coded hosts entries bypass DNS and point to on-premises IP addresses "
            "that will change.",
            "Replace with DNS records or update the entries as part of the cutover runbook.",
            [_ev("network.hosts", "network.hosts_file_entries", entries)],
        )


@rules.register("NET-002", Category.NETWORK, "Failing dependency connectivity")
def connectivity_failures(b: ServerBaseline):
    for t in b.network.connectivity_tests:
        if not t.success:
            yield finding(
                "NET-002",
                Category.NETWORK,
                Severity.LOW,
                f"{t.target}:{t.port} is unreachable from the source",
                "A dependency probe fails before migration; record it so it is not "
                "reported as a migration regression.",
                "Confirm whether the dependency is still in use.",
                [_ev(f"conn.{t.target}:{t.port}", "network.connectivity_tests", False, True)],
            )


# --- Services, tasks, applications -------------------------------------------------


@rules.register("SVC-001", Category.SERVICES, "Automatic services not running")
def stopped_auto_services(b: ServerBaseline):
    stopped = [s for s in b.services if s.start_mode.lower().startswith("auto") and s.status.lower() != "running"]
    # Windows has several auto-start services that legitimately stop (trigger-start).
    noise = {"gupdate", "sppsvc", "remoteregistry", "mapsbroker", "edgeupdate", "tiledatamodelsvc", "wbiosrvc"}
    stopped = [s for s in stopped if s.name.lower() not in noise]
    if stopped:
        yield finding(
            "SVC-001",
            Category.SERVICES,
            Severity.LOW,
            f"{len(stopped)} automatic service(s) not running on the source",
            "Recorded so post-migration validation does not treat them as regressions.",
            "Confirm whether they should be disabled.",
            [_ev(f"services.{s.name}", f"services[{s.name}].status", s.status, "Running") for s in stopped],
        )


@rules.register("TSK-001", Category.SCHEDULED_TASKS, "Scheduled tasks failing")
def failing_tasks(b: ServerBaseline):
    for t in b.scheduled_tasks:
        if t.enabled and t.last_result not in (None, 0, 267009, 267011):
            yield finding(
                "TSK-001",
                Category.SCHEDULED_TASKS,
                Severity.LOW,
                f"Scheduled task {t.name} last result 0x{t.last_result & 0xFFFFFFFF:X}",
                "Task is already failing before migration.",
                "Investigate or disable before cutover.",
                [_ev(f"task.{t.name}", f"scheduled_tasks[{t.name}].last_result", t.last_result, 0)],
            )


@rules.register("APP-001", Category.LICENSING, "Licence-sensitive software")
def licensing(b: ServerBaseline):
    for app in b.applications:
        lname = app.name.lower()
        for needle, vendor in LICENSING_SENSITIVE:
            if needle in lname:
                yield finding(
                    "APP-001",
                    Category.LICENSING,
                    Severity.INFO,
                    f"{app.name} requires a licensing decision",
                    f"{vendor} licensing differs between on-premises, licence-included EC2 "
                    "and BYOL/Dedicated Hosts.",
                    "Confirm licence mobility and choose the EC2 tenancy before cutover.",
                    [_ev(f"app.{app.name}", "applications", app.version)],
                )
                break


@rules.register("ARC-001", Category.ARCHITECTURE, "Failover clustering")
def clustering(b: ServerBaseline):
    features = {f.lower() for f in b.roles_features}
    if "failover-clustering" in features:
        yield finding(
            "ARC-001",
            Category.ARCHITECTURE,
            Severity.BLOCKER,
            "Windows Server Failover Clustering is installed",
            "Cluster nodes with shared storage cannot be rehosted node by node. Shared "
            "disks, cluster IPs and quorum must be redesigned for AWS (FSx, multi-subnet "
            "clusters, io2 Multi-Attach).",
            "Treat as a replatform: design the target cluster and migrate data, not disks.",
            [_ev("roles.failover-clustering", "roles_features", "Failover-Clustering")],
        )


# --- Security ----------------------------------------------------------------------


@rules.register("SEC-001", Category.SECURITY, "Certificates expiring")
def certificates(b: ServerBaseline):
    for cert in b.certificates:
        remaining = cert.not_after - b.collected_at
        if remaining < timedelta(0):
            sev, label = Severity.HIGH, "has expired"
        elif remaining < timedelta(days=30):
            sev, label = Severity.MEDIUM, f"expires in {remaining.days} days"
        else:
            continue
        yield finding(
            "SEC-001",
            Category.SECURITY,
            sev,
            f"Certificate {cert.subject} {label}",
            "Expired machine or TLS certificates cause handshake failures that are easily "
            "mistaken for migration network issues.",
            "Renew the certificate before the cutover window.",
            [_ev(f"cert.{cert.thumbprint[:8]}", "certificates", cert.not_after.isoformat())],
        )


# --- Performance & logs ------------------------------------------------------------


@rules.register("PERF-001", Category.PERFORMANCE, "Sustained high utilisation")
def high_utilisation(b: ServerBaseline):
    p = b.performance
    if (p.cpu_p95_pct or 0) > 85 or (p.memory_avg_pct or 0) > 90:
        yield finding(
            "PERF-001",
            Category.PERFORMANCE,
            Severity.MEDIUM,
            "Server runs close to capacity",
            f"CPU p95 {p.cpu_p95_pct}% / memory avg {p.memory_avg_pct}%. A like-for-like "
            "instance type will reproduce the bottleneck and makes post-migration "
            "performance comparison noisy.",
            "Size the EC2 instance one class up and validate with the performance baseline.",
            [_ev("perf.cpu_p95", "performance.cpu_p95_pct", p.cpu_p95_pct)],
        )


@rules.register("EVT-001", Category.EVENT_LOGS, "Recurring critical events")
def critical_events(b: ServerBaseline):
    critical = [e for e in b.event_logs if e.level.lower() in {"critical", "error"} and e.count >= 5]
    if critical:
        yield finding(
            "EVT-001",
            Category.EVENT_LOGS,
            Severity.LOW,
            f"{len(critical)} recurring error event(s) in the last 7 days",
            "Pre-existing errors become noise during post-migration troubleshooting.",
            "Capture them in the baseline so the AI troubleshooter can exclude them.",
            [_ev(f"event.{e.event_id}", f"event_logs[{e.source}:{e.event_id}]", e.count) for e in critical],
        )


# --- Dependencies ------------------------------------------------------------------


def map_dependencies(b: ServerBaseline) -> list[Dependency]:
    seen: dict[tuple[str, int], Dependency] = {}
    for c in b.network.established_connections:
        key = (c.remote_address, c.remote_port)
        if key in seen:
            continue
        seen[key] = Dependency(
            remote=c.remote_address,
            port=c.remote_port,
            process=c.process,
            hostname=c.remote_hostname,
            kind=PORT_KINDS.get(c.remote_port, "other"),
        )
    for t in b.network.connectivity_tests:
        key = (t.target, t.port)
        if key not in seen:
            seen[key] = Dependency(remote=t.target, port=t.port, kind=PORT_KINDS.get(t.port, "other"), hostname=t.target)
    return sorted(seen.values(), key=lambda d: (d.kind, d.remote, d.port))


@rules.register("NET-003", Category.NETWORK, "Hard-coded IP dependencies")
def ip_dependencies(b: ServerBaseline):
    # Connections to private IPs with no resolvable hostname are usually configured by IP.
    by_ip = [c for c in b.network.established_connections if _is_private(c.remote_address) and not c.remote_hostname]
    if by_ip:
        yield finding(
            "NET-003",
            Category.NETWORK,
            Severity.MEDIUM,
            f"{len(by_ip)} dependency connection(s) by IP address only",
            "Applications that connect by IP will keep pointing at on-premises addresses "
            "after the dependency moves.",
            "Find the configuration (connection strings, ODBC DSNs, registry) and switch "
            "to DNS names, or plan the dependency in the same wave.",
            [_ev(f"conn.{c.remote_address}:{c.remote_port}", "network.established_connections", c.process) for c in by_ip],
        )


# --- Scoring -----------------------------------------------------------------------


def classify(score: int, findings: list[Finding]) -> ReadinessClass:
    if any(f.severity == Severity.BLOCKER for f in findings) or score < 40:
        return ReadinessClass.BLOCKED
    if score < 60:
        return ReadinessClass.AT_RISK
    if score < 85 or any(f.severity == Severity.HIGH for f in findings):
        return ReadinessClass.READY_WITH_REMEDIATION
    return ReadinessClass.READY


def assess(server_id: str, baseline: ServerBaseline) -> ReadinessReport:
    findings: list[Finding] = []
    for rule in rules:
        findings.extend(rule.func(baseline))

    order = {s: i for i, s in enumerate(Severity)}
    findings.sort(key=lambda f: (order[f.severity], f.rule_id))

    breakdown = [ScoreLine(rule_id=f.rule_id, title=f.title, points=-f.score_impact) for f in findings if f.score_impact]
    score = max(0, 100 - sum(f.score_impact for f in findings))
    classification = classify(score, findings)

    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1

    blockers = counts["blocker"]
    high = counts["high"]
    summary = (
        f"{baseline.server.hostname} scored {score}/100 ({classification.value.replace('_', ' ')}). "
        f"{blockers} blocker(s), {high} high-risk and {counts['medium']} medium-risk finding(s)."
    )
    return ReadinessReport(
        server_id=server_id,
        score=score,
        classification=classification,
        summary=summary,
        findings=findings,
        score_breakdown=breakdown,
        dependencies=map_dependencies(baseline),
        counts=counts,
        engine_version=ENGINE_VERSION,
    )
