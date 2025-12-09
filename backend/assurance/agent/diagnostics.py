"""Catalogue of read-only diagnostics the investigation agent may run on a target instance.

Same pattern as the remediation catalogue: reviewed scripts, regex-validated parameters,
SSM documents named ``MA-Diag-*`` (deployed by infra/deploy_ssm_documents.py). Every script
must classify as ``read_only`` under the policy engine – a unit test enforces this – so the
agent can investigate freely without any path to changing the server.

In local/demo mode ``simulate`` answers from the latest target baseline, so results reflect
remediations already applied (fix DNS and the DC locator diagnostic starts succeeding).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from ..models import ServerBaseline
from ..remediation.catalog import RunbookParameter

SERVICE = RunbookParameter("ServiceName", "Windows service short name", r"[A-Za-z0-9_.\-$]{1,80}", "PayrollService")
HOST = RunbookParameter("Name", "DNS name to resolve", r"[A-Za-z0-9_.\-]{1,253}", "dc01.corp.example.com")
TARGET = RunbookParameter("Target", "Host name or IPv4 address", r"[A-Za-z0-9_.\-]{1,253}", "sql-prd01.corp.example.com")
PORT = RunbookParameter("Port", "TCP port", r"([1-9]\d{0,3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])", "1433")
TASK = RunbookParameter("TaskName", "Scheduled task name", r"[A-Za-z0-9 _.\-]{1,120}", "Payroll-NightlyExport")


@dataclass(frozen=True)
class Diagnostic:
    id: str
    title: str
    when_to_use: str
    ssm_document: str
    script: str
    simulate: Callable[[ServerBaseline, dict[str, str]], str]
    parameters: tuple[RunbookParameter, ...] = field(default_factory=tuple)


def _domain(b: ServerBaseline) -> str:
    return b.identity.domain or b.dns.primary_suffix or "corp.example.com"


def _dns_ok(b: ServerBaseline) -> bool:
    return bool(b.dns.resolution_tests) and all(t.resolved for t in b.dns.resolution_tests)


def _sim_secure_channel(b, p):
    if not b.identity.domain_joined:
        return "Test-ComputerSecureChannel : The computer is not joined to a domain."
    if b.identity.secure_channel_ok:
        return f"VERBOSE: The secure channel between the local computer and the domain {_domain(b)} is in good condition.\nTrue\n\nFlags: 30 HAS_IP HAS_TIMESERV\nTrusted DC Name \\\\{b.identity.domain_controller}\nTrust Verification Status = 0 0x0 NERR_Success"
    reason = "ERROR_NO_LOGON_SERVERS" if not _dns_ok(b) else "ERROR_ACCESS_DENIED (machine account password mismatch)"
    return f"VERBOSE: The secure channel between the local computer and the domain {_domain(b)} is broken.\nFalse\n\nI_NetLogonControl failed: Status = 1311 0x51f {reason}"


def _sim_dc_locator(b, p):
    if _dns_ok(b):
        return f"           DC: \\\\{b.identity.domain_controller}\n      Address: \\\\{(b.dns.servers or ['10.10.0.10'])[0]}\n     Dom Name: {_domain(b)}\n  Forest Name: {_domain(b)}\n Dc Site Name: {b.identity.ad_site or 'Default-First-Site-Name'}\nThe command completed successfully"
    return f"Getting DC name failed: Status = 1355 0x54b ERROR_NO_SUCH_DOMAIN\n(querying _ldap._tcp.dc._msdcs.{_domain(b)} via {', '.join(b.dns.servers) or 'no resolvers'})"


def _sim_dns_config(b, p):
    lines = ["InterfaceAlias  AddressFamily ServerAddresses   DHCP"]
    for a in b.network.adapters:
        lines.append(f"{a.name:<15} IPv4          {{{', '.join(a.dns_servers)}}}  {a.dhcp_enabled}")
    lines.append(f"\nSuffixSearchList : {{{', '.join(b.dns.search_suffixes)}}}")
    return "\n".join(lines)


def _sim_resolve(b, p):
    name = p["Name"].lower()
    for t in b.dns.resolution_tests:
        if t.name.lower() == name or t.name.lower().startswith(name + "."):
            if t.resolved:
                return f"Name                          Type   TTL   Section    IPAddress\n{t.name:<29} A      1200  Answer     {', '.join(t.addresses)}"
            return f"Resolve-DnsName : {t.name} : DNS name does not exist (DNS_ERROR_RCODE_NAME_ERROR 9003)"
    internal = name.endswith(_domain(b).lower()) or "." not in name
    if internal and not _dns_ok(b):
        return f"Resolve-DnsName : {name} : This operation returned because the timeout period expired (servers: {', '.join(b.dns.servers)})"
    return f"Name                          Type   TTL   Section    IPAddress\n{name:<29} A      300   Answer     10.10.5.20"


def _sim_service(b, p):
    name = p["ServiceName"].lower()
    s = next((x for x in b.services if x.name.lower() == name), None)
    if s is None:
        return f"No service named '{p['ServiceName']}' is installed."
    out = [f"Name      : {s.name}\nState     : {s.status}\nStartMode : {s.start_mode}\nStartName : {s.account}"]
    related = [e for e in b.event_logs if e.source == "Service Control Manager" and (s.name.lower() in e.message.lower() or (s.display_name or "#").lower() in e.message.lower())]
    if related:
        out.append("\nRecent Service Control Manager events:")
        out += [f"  {e.event_id} x{e.count}: {e.message}" for e in related]
    elif s.status != "Running":
        out.append("\nNo Service Control Manager errors recorded for this service.")
    return "\n".join(out)


def _sim_tcp(b, p):
    target, port = p["Target"].lower(), int(p["Port"])
    for t in b.network.connectivity_tests:
        if t.target.lower().startswith(target) and t.port == port:
            if t.success:
                return f"ComputerName     : {t.target}\nRemotePort       : {port}\nTcpTestSucceeded : True\nLatency (ms)     : {t.latency_ms}"
            if not _dns_ok(b) and not target.replace(".", "").isdigit():
                return f"WARNING: Name resolution of {t.target} failed\nTcpTestSucceeded : False"
            return f"WARNING: TCP connect to ({t.target} : {port}) failed\nComputerName     : {t.target}\nRemotePort       : {port}\nPingSucceeded    : True\nTcpTestSucceeded : False"
    if not _dns_ok(b) and not target.replace(".", "").isdigit():
        return f"WARNING: Name resolution of {target} failed\nTcpTestSucceeded : False"
    return f"ComputerName     : {target}\nRemotePort       : {port}\nTcpTestSucceeded : True"


def _sim_time(b, p):
    skew = b.identity.time_skew_seconds or 0
    return (
        f"Leap Indicator: 0(no warning)\nStratum: {'1 (primary reference - syncd by radio clock)' if 'CMOS' in (b.identity.time_source or '') else '4 (secondary reference)'}\n"
        f"Source: {b.identity.time_source}\nPhase Offset: {skew:.4f}s\n\n"
        f"Tracking {b.identity.domain_controller or 'dc01'}: offset {skew:+.4f}s"
    )


def _sim_kerberos(b, p):
    if b.identity.kerberos_tgt_ok:
        return f"Current LogonId is 0:0x3e7\nCached TGT:\nServiceName        : krbtgt\nTargetName (SPN)   : krbtgt/{_domain(b).upper()}\nClientName         : {b.server.hostname}$\nKerbTicket Flags   : 0x40e10000 -> forwardable renewable initial pre_authent name_canonicalize"
    if abs(b.identity.time_skew_seconds or 0) > 300:
        return "klist failed with 0xc000133(-1073741517/0xc0000133): The time at the Primary Domain Controller is different than the time at the Backup Domain Controller or member server by too large an amount. (KRB_AP_ERR_SKEW)"
    if not _dns_ok(b):
        return "klist failed with 0xc000005e(-1073741730): There are currently no logon servers available to service the logon request."
    return "klist failed with 0xc000006d: The attempted logon is invalid (machine account password mismatch)."


def _sim_perf(b, p):
    perf = b.performance
    return (
        f"\\Processor(_Total)\\% Processor Time        avg {perf.cpu_avg_pct}  p95 {perf.cpu_p95_pct}\n"
        f"\\Memory\\% Committed Bytes In Use          avg {perf.memory_avg_pct}\n"
        f"\\PhysicalDisk(_Total)\\Avg. Disk sec/Transfer avg {(perf.disk_latency_ms or 0) / 1000:.4f}\n"
        f"Instance hardware: {b.hardware.model}, {b.hardware.cpu_cores} vCPU, {b.hardware.memory_gb} GB"
    )


def _sim_task(b, p):
    t = next((x for x in b.scheduled_tasks if x.name.lower() == p["TaskName"].lower()), None)
    if t is None:
        return f"No scheduled task named '{p['TaskName']}'."
    code = (t.last_result or 0) & 0xFFFFFFFF
    meaning = {0: "The operation completed successfully.", 0x8007052E: "Logon failure: unknown user name or bad password.", 0x80070002: "The system cannot find the file specified."}.get(code, "")
    return f"TaskName       : {t.name}\nTaskPath       : {t.path}\nRunAs          : {t.run_as}\nLastTaskResult : 0x{code:X} {meaning}"


DIAGNOSTICS: dict[str, Diagnostic] = {
    d.id: d
    for d in [
        Diagnostic("DIAG-SECURE-CHANNEL", "Test domain secure channel", "Suspected trust / machine account problems: NETLOGON 5719/3210, domain logon failures.", "MA-Diag-SecureChannel",
                   "Test-ComputerSecureChannel -Verbose\nnltest /sc_query:$env:USERDNSDOMAIN", _sim_secure_channel),
        Diagnostic("DIAG-DC-LOCATOR", "Locate a domain controller", "Check whether the instance can discover a DC (DNS SRV + LDAP ping).", "MA-Diag-DcLocator",
                   "nltest /dsgetdc:$env:USERDNSDOMAIN", _sim_dc_locator),
        Diagnostic("DIAG-DNS-CONFIG", "Show DNS client configuration", "See which resolvers and suffixes the adapter actually uses.", "MA-Diag-DnsConfig",
                   "Get-DnsClientServerAddress -AddressFamily IPv4\nGet-DnsClientGlobalSetting | Select-Object SuffixSearchList", _sim_dns_config),
        Diagnostic("DIAG-DNS-RESOLVE", "Resolve a name", "Test whether a specific dependency or DC name resolves from the instance.", "MA-Diag-DnsResolve",
                   "Resolve-DnsName -Name '{{Name}}' -DnsOnly", _sim_resolve, (HOST,)),
        Diagnostic("DIAG-SERVICE", "Inspect a service", "Get a service's state, logon account and its recent Service Control Manager errors.", "MA-Diag-Service",
                   "Get-CimInstance Win32_Service -Filter \"Name='{{ServiceName}}'\" | Select-Object Name,State,StartMode,StartName\n"
                   "Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'; StartTime=(Get-Date).AddDays(-1)} -MaxEvents 50 | Where-Object { $_.Message -match '{{ServiceName}}' } | Select-Object Id,TimeCreated,Message",
                   _sim_service, (SERVICE,)),
        Diagnostic("DIAG-TCP", "Test a TCP connection", "Check network reachability of a dependency (DC, database, file share, backup target).", "MA-Diag-Tcp",
                   "Test-NetConnection -ComputerName '{{Target}}' -Port {{Port}} -InformationLevel Detailed", _sim_tcp, (TARGET, PORT)),
        Diagnostic("DIAG-TIME", "Show time service status", "Suspected clock skew or wrong time source (Kerberos KRB_AP_ERR_SKEW, Time-Service 129/36).", "MA-Diag-Time",
                   "w32tm /query /status\nw32tm /query /source", _sim_time),
        Diagnostic("DIAG-KERBEROS", "Request a Kerberos TGT for the machine", "Check end-to-end Kerberos for the computer account.", "MA-Diag-Kerberos",
                   "klist -li 0x3e7 tgt", _sim_kerberos),
        Diagnostic("DIAG-PERF", "Sample performance counters", "Suspected under-provisioning: CPU, memory, disk latency.", "MA-Diag-Perf",
                   "Get-Counter '\\Processor(_Total)\\% Processor Time','\\Memory\\% Committed Bytes In Use','\\PhysicalDisk(_Total)\\Avg. Disk sec/Transfer' -SampleInterval 5 -MaxSamples 6", _sim_perf),
        Diagnostic("DIAG-SCHEDULED-TASK", "Inspect a scheduled task", "Explain a failing scheduled task's last result and run-as account.", "MA-Diag-ScheduledTask",
                   "Get-ScheduledTask -TaskName '{{TaskName}}' | Select-Object TaskName,TaskPath,@{n='RunAs';e={$_.Principal.UserId}}\nGet-ScheduledTaskInfo -TaskName '{{TaskName}}' | Select-Object LastRunTime,LastTaskResult",
                   _sim_task, (TASK,)),
    ]
}
