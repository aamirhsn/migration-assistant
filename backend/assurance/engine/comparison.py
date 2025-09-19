"""Post-migration validation: compare the target (EC2) baseline with the source baseline.

The comparison distinguishes *expected* change (new IP addresses, AWS drivers and agents,
different hardware) from *regressions* (services that ran on-premises and do not run on
EC2, names that resolved and no longer do, broken domain trust, slower disks). Each
regression becomes a finding with evidence that cites both baselines.
"""

from __future__ import annotations

from collections.abc import Iterable

from ..models import (
    Category,
    ComparisonReport,
    ConfigDiff,
    DiffKind,
    Evidence,
    Finding,
    HealthStatus,
    ServerBaseline,
    Severity,
)
from .rules import finding

ENGINE_VERSION = "comparison-1.2.0"

# Software and services AWS adds to a migrated instance. Their appearance is expected.
EXPECTED_ADDITIONS = (
    "amazon ssm agent",
    "amazonssmagent",
    "aws tools for windows",
    "aws pv drivers",
    "aws nvme",
    "aws ena",
    "amazon cloudwatch agent",
    "amazoncloudwatchagent",
    "ec2launch",
    "ec2config",
    "aws replication agent",
    "awsliteagent",
)

# Software that disappears legitimately when leaving a hypervisor.
EXPECTED_REMOVALS = ("vmware tools", "vmtools", "hyper-v integration", "vmicheartbeat", "vmictimesync", "vmicvss")

PERF_TOLERANCE = {"cpu_avg_pct": 1.5, "memory_avg_pct": 1.3, "disk_latency_ms": 2.0}


def _is_expected(name: str, patterns: Iterable[str]) -> bool:
    lname = name.lower()
    return any(p in lname for p in patterns)


def _ev(ref: str, path: str, observed, expected) -> Evidence:
    return Evidence(ref=ref, source="comparison", path=path, observed=observed, expected=expected)


def _services(src: ServerBaseline, tgt: ServerBaseline, diffs: list[ConfigDiff], findings: list[Finding]) -> str:
    target = {s.name.lower(): s for s in tgt.services}
    source = {s.name.lower(): s for s in src.services}
    failed: list[tuple] = []
    for key, s in source.items():
        t = target.get(key)
        if t is None:
            expected = _is_expected(s.name, EXPECTED_REMOVALS)
            diffs.append(ConfigDiff(category=Category.SERVICES, item=s.name, kind=DiffKind.MISSING, source_value=s.status, expected=expected))
            if not expected and s.status.lower() == "running":
                failed.append((s, None))
            continue
        if s.status.lower() == "running" and t.status.lower() != "running":
            diffs.append(ConfigDiff(category=Category.SERVICES, item=s.name, kind=DiffKind.REGRESSED, source_value=s.status, target_value=t.status))
            failed.append((s, t))
        elif s.start_mode != t.start_mode:
            diffs.append(ConfigDiff(category=Category.SERVICES, item=f"{s.name} start mode", kind=DiffKind.CHANGED, source_value=s.start_mode, target_value=t.start_mode))
        if (s.account or "").lower() != (t.account or "").lower():
            diffs.append(ConfigDiff(category=Category.SERVICES, item=f"{s.name} logon account", kind=DiffKind.CHANGED, source_value=s.account, target_value=t.account))
    for key, t in target.items():
        if key not in source:
            diffs.append(ConfigDiff(category=Category.SERVICES, item=t.name, kind=DiffKind.ADDED, target_value=t.status, expected=_is_expected(t.name, EXPECTED_ADDITIONS)))

    for s, t in failed:
        is_custom = (s.account or "").lower() not in {"localsystem", "nt authority\\networkservice", "nt authority\\localservice", ""}
        findings.append(
            finding(
                "VAL-SVC-001",
                Category.SERVICES,
                Severity.HIGH,
                f"Service {s.display_name or s.name} is {'missing' if t is None else t.status.lower()} on target",
                f"Running on the source under {s.account or 'LocalSystem'}; "
                + ("not installed on the target." if t is None else f"{t.status} on the target (start mode {t.start_mode})."),
                "Check the System event log for Service Control Manager events 7000/7009/7034/7038 "
                + ("and validate the service account password and logon rights." if is_custom else "and the service dependencies."),
                [
                    Evidence(ref=f"services.{s.name}", source="target", path=f"services[{s.name}].status", observed=None if t is None else t.status, expected="Running"),
                ],
                ["RB-SERVICE-RESTART"] + (["RB-SERVICE-ACCOUNT-RESET"] if is_custom else []),
            )
        )
    return "fail" if failed else "pass"


def _tasks(src, tgt, diffs, findings) -> str:
    target = {t.name.lower(): t for t in tgt.scheduled_tasks}
    status = "pass"
    for s in src.scheduled_tasks:
        t = target.get(s.name.lower())
        if t is None:
            diffs.append(ConfigDiff(category=Category.SCHEDULED_TASKS, item=s.name, kind=DiffKind.MISSING, source_value=s.state))
            status = "fail"
            continue
        src_ok = s.last_result in (None, 0, 267009, 267011)
        tgt_ok = t.last_result in (None, 0, 267009, 267011)
        if src_ok and not tgt_ok:
            diffs.append(ConfigDiff(category=Category.SCHEDULED_TASKS, item=s.name, kind=DiffKind.REGRESSED, source_value=s.last_result, target_value=t.last_result))
            findings.append(
                finding(
                    "VAL-TSK-001",
                    Category.SCHEDULED_TASKS,
                    Severity.MEDIUM,
                    f"Scheduled task {s.name} now fails (0x{(t.last_result or 0) & 0xFFFFFFFF:X})",
                    f"Succeeded on the source; runs as {t.run_as}.",
                    "Check the run-as credentials and any UNC paths or IPs the task uses.",
                    [Evidence(ref=f"task.{s.name}", source="target", path=f"scheduled_tasks[{s.name}].last_result", observed=t.last_result, expected=0)],
                )
            )
            status = "fail"
    return status


def _applications(src, tgt, diffs, findings) -> str:
    target = {a.name.lower(): a for a in tgt.applications}
    source = {a.name.lower(): a for a in src.applications}
    missing = []
    for key, a in source.items():
        t = target.get(key)
        if t is None:
            expected = _is_expected(a.name, EXPECTED_REMOVALS)
            diffs.append(ConfigDiff(category=Category.APPLICATIONS, item=a.name, kind=DiffKind.MISSING, source_value=a.version, expected=expected))
            if not expected:
                missing.append(a)
        elif (a.version or "") != (t.version or ""):
            diffs.append(ConfigDiff(category=Category.APPLICATIONS, item=a.name, kind=DiffKind.CHANGED, source_value=a.version, target_value=t.version))
    for key, t in target.items():
        if key not in source:
            diffs.append(ConfigDiff(category=Category.APPLICATIONS, item=t.name, kind=DiffKind.ADDED, target_value=t.version, expected=_is_expected(t.name, EXPECTED_ADDITIONS)))
    if missing:
        findings.append(
            finding(
                "VAL-APP-001",
                Category.APPLICATIONS,
                Severity.HIGH,
                f"{len(missing)} application(s) missing on target",
                ", ".join(a.name for a in missing),
                "Confirm the replication completed and the volume containing the "
                "application was included.",
                [Evidence(ref=f"app.{a.name}", source="target", path="applications", observed=None, expected=a.version) for a in missing],
            )
        )
        return "fail"
    return "pass"


def _identity(src, tgt, diffs, findings) -> str:
    si, ti = src.identity, tgt.identity
    status = "pass"
    if si.domain_joined and not ti.domain_joined:
        findings.append(finding("VAL-ID-001", Category.IDENTITY, Severity.BLOCKER, "Target is no longer domain joined", "", "Rejoin the domain.", [_ev("identity.domain_joined", "identity.domain_joined", False, True)]))
        return "fail"
    if si.secure_channel_ok is not False and ti.secure_channel_ok is False:
        diffs.append(ConfigDiff(category=Category.IDENTITY, item="Secure channel", kind=DiffKind.REGRESSED, source_value=True, target_value=False))
        findings.append(
            finding(
                "VAL-ID-002",
                Category.IDENTITY,
                Severity.HIGH,
                "Domain secure channel broken on target",
                "The machine account password on the instance no longer matches Active "
                "Directory. Typical causes: the source was powered on and rotated its "
                "password after the replication snapshot, or the test instance was joined "
                "under the same name.",
                "Repair with Test-ComputerSecureChannel -Repair (requires domain credentials) "
                "and ensure the source is shut down after cutover.",
                [_ev("identity.secure_channel", "identity.secure_channel_ok", False, True)],
                ["RB-SECURE-CHANNEL-REPAIR"],
            )
        )
        status = "fail"
    if si.kerberos_tgt_ok is not False and ti.kerberos_tgt_ok is False:
        diffs.append(ConfigDiff(category=Category.IDENTITY, item="Kerberos TGT", kind=DiffKind.REGRESSED, source_value=True, target_value=False))
        findings.append(
            finding(
                "VAL-ID-003",
                Category.IDENTITY,
                Severity.HIGH,
                "Kerberos ticket request fails on target",
                "The instance cannot obtain a ticket-granting ticket.",
                "Check time skew, DC reachability on TCP/UDP 88 and the secure channel.",
                [_ev("identity.kerberos", "identity.kerberos_tgt_ok", False, True)],
            )
        )
        status = "fail"
    skew = ti.time_skew_seconds
    if skew is not None and abs(skew) > 300 and not (si.time_skew_seconds and abs(si.time_skew_seconds) > 300):
        diffs.append(ConfigDiff(category=Category.IDENTITY, item="Time skew (s)", kind=DiffKind.REGRESSED, source_value=si.time_skew_seconds, target_value=skew))
        findings.append(
            finding(
                "VAL-ID-004",
                Category.IDENTITY,
                Severity.HIGH,
                f"Clock skew of {skew:.0f}s on target exceeds Kerberos tolerance",
                f"Time source on target: {ti.time_source or 'unknown'} (source used {si.time_source or 'unknown'}).",
                "Point the instance at the domain hierarchy (w32tm /config /syncfromflags:domhier) and resync.",
                [_ev("identity.time_skew", "identity.time_skew_seconds", skew, "<300")],
                ["RB-TIME-RESYNC"],
            )
        )
        status = "fail"
    if (si.time_source or "") != (ti.time_source or ""):
        diffs.append(ConfigDiff(category=Category.IDENTITY, item="Time source", kind=DiffKind.CHANGED, source_value=si.time_source, target_value=ti.time_source))
    return status


def _dns(src, tgt, diffs, findings) -> str:
    target = {t.name.lower(): t for t in tgt.dns.resolution_tests}
    broken = []
    for s in src.dns.resolution_tests:
        t = target.get(s.name.lower())
        if s.resolved and t is not None and not t.resolved:
            broken.append(s.name)
            diffs.append(ConfigDiff(category=Category.DNS, item=f"Resolve {s.name}", kind=DiffKind.REGRESSED, source_value=s.addresses, target_value="NXDOMAIN/timeout"))
    if sorted(src.dns.servers) != sorted(tgt.dns.servers):
        diffs.append(ConfigDiff(category=Category.DNS, item="DNS servers", kind=DiffKind.CHANGED, source_value=src.dns.servers, target_value=tgt.dns.servers, expected=not broken))
    if src.dns.search_suffixes != tgt.dns.search_suffixes:
        diffs.append(ConfigDiff(category=Category.DNS, item="Search suffixes", kind=DiffKind.CHANGED, source_value=src.dns.search_suffixes, target_value=tgt.dns.search_suffixes))
    if broken:
        findings.append(
            finding(
                "VAL-DNS-001",
                Category.DNS,
                Severity.HIGH,
                f"{len(broken)} name(s) no longer resolve on target",
                f"Failing: {', '.join(broken)}. Target DNS servers: {', '.join(tgt.dns.servers) or 'none'}.",
                "Point the instance at resolvers that can answer the internal zones "
                "(domain controllers or Route 53 Resolver outbound endpoint) and check "
                "the search suffix list.",
                [Evidence(ref=f"dns.{n}", source="target", path="dns.resolution_tests", observed=False, expected=True) for n in broken]
                + [_ev("dns.servers", "dns.servers", tgt.dns.servers, src.dns.servers)],
                ["RB-DNS-SET-SERVERS", "RB-DNS-FLUSH-REGISTER"],
            )
        )
        return "fail"
    return "pass"


def _connectivity(src, tgt, diffs, findings) -> str:
    target = {(t.target.lower(), t.port): t for t in tgt.network.connectivity_tests}
    failed = []
    for s in src.network.connectivity_tests:
        t = target.get((s.target.lower(), s.port))
        if s.success and t is not None and not t.success:
            failed.append((s, t))
            diffs.append(ConfigDiff(category=Category.NETWORK, item=f"{s.target}:{s.port}", kind=DiffKind.REGRESSED, source_value="reachable", target_value="unreachable", note=s.purpose))
    if failed:
        findings.append(
            finding(
                "VAL-NET-001",
                Category.NETWORK,
                Severity.HIGH,
                f"{len(failed)} dependency endpoint(s) unreachable from target",
                "; ".join(f"{s.target}:{s.port} ({s.purpose or 'dependency'})" for s, _ in failed),
                "Check security group egress, NACLs, the route to on-premises (Direct "
                "Connect/VPN), and the Windows Firewall profile on the instance.",
                [Evidence(ref=f"conn.{s.target}:{s.port}", source="target", path="network.connectivity_tests", observed=False, expected=True) for s, _ in failed],
            )
        )
        return "fail"
    return "pass"


def _ports(src, tgt, diffs, findings) -> str:
    target = {(p.port, p.protocol) for p in tgt.network.listening_ports}
    missing = [p for p in src.network.listening_ports if (p.port, p.protocol) not in target]
    for p in missing:
        diffs.append(ConfigDiff(category=Category.NETWORK, item=f"Listening {p.protocol}/{p.port}", kind=DiffKind.MISSING, source_value=p.process))
    if missing:
        findings.append(
            finding(
                "VAL-NET-002",
                Category.NETWORK,
                Severity.MEDIUM,
                f"{len(missing)} port(s) no longer listening",
                ", ".join(f"{p.port}/{p.protocol} ({p.process})" for p in missing),
                "Usually a consequence of a failed service; fix the service first.",
                [Evidence(ref=f"port.{p.port}", source="target", path="network.listening_ports", observed=None, expected=p.port) for p in missing],
            )
        )
        return "warn"
    return "pass"


def _firewall(src, tgt, diffs, findings) -> str:
    changed = {k: v for k, v in tgt.network.firewall_profiles.items() if src.network.firewall_profiles.get(k) != v}
    for k, v in changed.items():
        diffs.append(ConfigDiff(category=Category.NETWORK, item=f"Firewall profile {k}", kind=DiffKind.CHANGED, source_value=src.network.firewall_profiles.get(k), target_value=v))
    return "warn" if changed else "pass"


def _performance(src, tgt, diffs, findings) -> str:
    status = "pass"
    for field, factor in PERF_TOLERANCE.items():
        s = getattr(src.performance, field)
        t = getattr(tgt.performance, field)
        if s is None or t is None or s == 0:
            continue
        if t > s * factor:
            status = "warn"
            diffs.append(ConfigDiff(category=Category.PERFORMANCE, item=field, kind=DiffKind.REGRESSED, source_value=s, target_value=t))
            findings.append(
                finding(
                    "VAL-PERF-001",
                    Category.PERFORMANCE,
                    Severity.MEDIUM,
                    f"{field.replace('_', ' ')} degraded {t / s:.1f}x",
                    f"Source {s}, target {t} (tolerance {factor}x).",
                    "Review instance type and EBS volume type/IOPS; confirm ENA and NVMe "
                    "drivers are current.",
                    [_ev(f"perf.{field}", f"performance.{field}", t, s)],
                )
            )
    return status


def _certificates(src, tgt, diffs, findings) -> str:
    target = {c.thumbprint for c in tgt.certificates}
    missing = [c for c in src.certificates if c.thumbprint not in target]
    for c in missing:
        diffs.append(ConfigDiff(category=Category.SECURITY, item=f"Certificate {c.subject}", kind=DiffKind.MISSING, source_value=c.thumbprint))
    if missing:
        findings.append(
            finding("VAL-SEC-001", Category.SECURITY, Severity.HIGH, f"{len(missing)} certificate(s) missing on target", ", ".join(c.subject for c in missing), "Re-import from backup or re-enrol.", [Evidence(ref=f"cert.{c.thumbprint[:8]}", source="target", path="certificates", expected=c.thumbprint) for c in missing])
        )
        return "fail"
    return "pass"


def _events(src, tgt, diffs, findings) -> str:
    source_ids = {(e.source.lower(), e.event_id) for e in src.event_logs}
    new = [e for e in tgt.event_logs if e.level.lower() in {"critical", "error"} and (e.source.lower(), e.event_id) not in source_ids]
    if new:
        findings.append(
            finding(
                "VAL-EVT-001",
                Category.EVENT_LOGS,
                Severity.MEDIUM,
                f"{len(new)} new error event type(s) since migration",
                "; ".join(f"{e.source} {e.event_id}" for e in new[:6]),
                "Use AI troubleshooting to correlate these with configuration differences.",
                [Evidence(ref=f"event.{e.source}.{e.event_id}", source="target", path="event_logs", observed=e.message[:200]) for e in new],
            )
        )
        return "warn"
    return "pass"


def _network_identity(src, tgt, diffs, findings) -> None:
    if sorted(src.server.ip_addresses) != sorted(tgt.server.ip_addresses):
        diffs.append(ConfigDiff(category=Category.NETWORK, item="IP addresses", kind=DiffKind.CHANGED, source_value=src.server.ip_addresses, target_value=tgt.server.ip_addresses, expected=True))
    if src.server.hostname.lower() != tgt.server.hostname.lower():
        diffs.append(ConfigDiff(category=Category.NETWORK, item="Hostname", kind=DiffKind.CHANGED, source_value=src.server.hostname, target_value=tgt.server.hostname))
        findings.append(finding("VAL-NET-003", Category.NETWORK, Severity.HIGH, "Hostname changed on target", f"{src.server.hostname} → {tgt.server.hostname}", "Rename the instance or update SPNs, DNS and consumers.", [_ev("server.hostname", "server.hostname", tgt.server.hostname, src.server.hostname)]))
    if src.hardware.memory_gb and tgt.hardware.memory_gb and tgt.hardware.memory_gb < src.hardware.memory_gb:
        diffs.append(ConfigDiff(category=Category.PERFORMANCE, item="Memory (GB)", kind=DiffKind.CHANGED, source_value=src.hardware.memory_gb, target_value=tgt.hardware.memory_gb))
    if (src.hardware.cpu_cores or 0) != (tgt.hardware.cpu_cores or 0):
        diffs.append(ConfigDiff(category=Category.PERFORMANCE, item="vCPU", kind=DiffKind.CHANGED, source_value=src.hardware.cpu_cores, target_value=tgt.hardware.cpu_cores, expected=True))


CHECKS = [
    ("services", _services),
    ("scheduled_tasks", _tasks),
    ("applications", _applications),
    ("identity", _identity),
    ("dns", _dns),
    ("connectivity", _connectivity),
    ("listening_ports", _ports),
    ("firewall", _firewall),
    ("certificates", _certificates),
    ("performance", _performance),
    ("event_logs", _events),
]


def compare(server_id: str, source: ServerBaseline, target: ServerBaseline) -> ComparisonReport:
    diffs: list[ConfigDiff] = []
    findings: list[Finding] = []
    checks: dict[str, str] = {}
    _network_identity(source, target, diffs, findings)
    for name, check in CHECKS:
        checks[name] = check(source, target, diffs, findings)

    order = {s: i for i, s in enumerate(Severity)}
    findings.sort(key=lambda f: (order[f.severity], f.rule_id))

    if any(f.severity in (Severity.BLOCKER, Severity.HIGH) for f in findings):
        status = HealthStatus.FAILED
    elif findings:
        status = HealthStatus.DEGRADED
    else:
        status = HealthStatus.HEALTHY

    failed = [k for k, v in checks.items() if v == "fail"]
    unexpected = sum(1 for d in diffs if not d.expected)
    summary = (
        f"{target.server.hostname} on {target.server.instance_id or 'EC2'} is {status.value}: "
        f"{len(failed)} failed check(s){' (' + ', '.join(failed) + ')' if failed else ''}, "
        f"{unexpected} unexpected difference(s) out of {len(diffs)}."
    )
    return ComparisonReport(
        server_id=server_id,
        source_collected_at=source.collected_at,
        target_collected_at=target.collected_at,
        status=status,
        summary=summary,
        findings=findings,
        diffs=diffs,
        checks=checks,
        engine_version=ENGINE_VERSION,
    )
