"""Sample estate and simulated migration failures.

Eight Windows servers across three waves. Four have been cut over to EC2 with different,
realistic post-migration failures; four are still pre-migration with varying readiness.

Migrated
  app-payroll01  DNS points at AmazonProvidedDNS → DC locator fails → secure channel broken
                 → PayrollService (domain account) fails with logon failure 1069. Fixing it
                 needs the right *order*: DNS, then secure channel, then the service.
  sql-report01   Time source fell back to the local CMOS clock (Hyper-V time sync provider
                 gone) → 9 min skew → Kerberos KRB_AP_ERR_SKEW → SQL Server Agent fails;
                 disk latency regressed (gp2 volume).
  file-srv03     Security group blocks the backup server and a hosts-file entry points at an
                 on-premises IP → degraded.
  web-portal02   Clean migration; only expected differences (IPs, AWS agents, drivers).

Pre-migration
  app-legacy04   Windows Server 2008 R2, pending reboot, low disk, expired cert, static DNS.
  clu-sql05      Failover cluster node → blocked.
  app-batch06    Ready.
  web-intra07    Ready with minor findings.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

DOMAIN = "corp.example.com"
DC1, DC2 = "10.10.0.10", "10.10.0.11"
AWS_DNS = "10.20.0.2"

BASE_SERVICES = [
    ("W32Time", "Windows Time", "Running", "Auto", "NT AUTHORITY\\LocalService"),
    ("Netlogon", "Netlogon", "Running", "Auto", "LocalSystem"),
    ("Dnscache", "DNS Client", "Running", "Auto", "NT AUTHORITY\\NetworkService"),
    ("LanmanServer", "Server", "Running", "Auto", "LocalSystem"),
    ("LanmanWorkstation", "Workstation", "Running", "Auto", "NT AUTHORITY\\NetworkService"),
    ("WinRM", "Windows Remote Management", "Running", "Auto", "NT AUTHORITY\\NetworkService"),
    ("EventLog", "Windows Event Log", "Running", "Auto", "NT AUTHORITY\\LocalService"),
    ("Schedule", "Task Scheduler", "Running", "Auto", "LocalSystem"),
    ("gupdate", "Google Update", "Stopped", "Auto", "LocalSystem"),
]
VMWARE = [("VMTools", "VMware Tools", "Running", "Auto", "LocalSystem")]
AWS_SERVICES = [
    ("AmazonSSMAgent", "Amazon SSM Agent", "Running", "Auto", "LocalSystem"),
    ("AmazonCloudWatchAgent", "Amazon CloudWatch Agent", "Running", "Auto", "LocalSystem"),
]
AWS_APPS = [("Amazon SSM Agent", "3.3.1142.0", "Amazon Web Services"), ("AWS PV Drivers", "8.4.3", "Amazon Web Services"), ("Amazon CloudWatch Agent", "1.300041.0", "Amazon")]
COMMON_APPS = [("Microsoft Visual C++ 2015-2022 Redistributable (x64)", "14.38.33130", "Microsoft Corporation"), ("CrowdStrike Windows Sensor", "7.10.17706", "CrowdStrike, Inc."), ("VMware Tools", "12.3.0", "VMware, Inc.")]


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _svc(name, display, status, mode, account):
    return {"name": name, "display_name": display, "status": status, "start_mode": mode, "account": account}


def _app(name, version, publisher):
    return {"name": name, "version": version, "publisher": publisher}


def _evt(log, eid, level, source, message, count=1, hours_ago=2):
    return {"log": log, "event_id": eid, "level": level, "source": source, "time_created": (_now() - timedelta(hours=hours_ago)).isoformat(), "message": message, "count": count}


def source_baseline(
    hostname: str,
    os_caption: str,
    os_version: str,
    ip: str,
    *,
    environment="production",
    services=(),
    apps=(),
    tasks=(),
    accounts=(),
    ports=(),
    connections=(),
    probes=(),
    dns_tests=("dc01", "dc02", "sql-prd01", "fileshare"),
    certs=(),
    features=(),
    shares=(),
    perf=None,
    events=(),
    cores=4,
    memory=16,
    disks=None,
    pending_reboot=False,
    static_dns=False,
    hosts_entries=(),
    skew=0.8,
    spns=(),
    days_ago=21,
    secure_channel=True,
) -> dict:
    collected = _now() - timedelta(days=days_ago)
    return {
        "schema_version": "1.0",
        "collector_version": "1.4.0",
        "collected_at": collected.isoformat(),
        "role": "source",
        "server": {"hostname": hostname.upper(), "fqdn": f"{hostname}.{DOMAIN}", "domain": DOMAIN, "environment": environment, "location": "LON-DC1", "ip_addresses": [ip]},
        "os": {
            "caption": os_caption,
            "version": os_version,
            "build": os_version.split(".")[-1],
            "architecture": "64-bit",
            "install_date": (collected - timedelta(days=1400)).isoformat(),
            "last_boot": (collected - timedelta(days=37)).isoformat(),
            "timezone": "GMT Standard Time",
            "locale": "en-GB",
            "activation_status": "Licensed",
            "pending_reboot": pending_reboot,
        },
        "hardware": {
            "manufacturer": "VMware, Inc.",
            "model": "VMware7,1",
            "cpu_cores": cores,
            "memory_gb": memory,
            "firmware": "UEFI",
            "disks": disks or [{"drive": "C:", "size_gb": 100, "free_gb": 41.2, "filesystem": "NTFS", "is_system": True}, {"drive": "D:", "size_gb": 200, "free_gb": 120.5, "filesystem": "NTFS"}],
        },
        "network": {
            "adapters": [{"name": "Ethernet0", "ip_addresses": [ip], "gateway": ip.rsplit(".", 1)[0] + ".1", "dns_servers": [DC1, DC2], "dhcp_enabled": not static_dns, "mac_address": "00:50:56:8A:12:34"}],
            "listening_ports": [{"port": 3389, "protocol": "TCP", "process": "svchost"}, {"port": 5985, "protocol": "TCP", "process": "System"}] + list(ports),
            "established_connections": [{"remote_address": DC1, "remote_port": 389, "process": "lsass", "remote_hostname": f"dc01.{DOMAIN}"}, {"remote_address": DC1, "remote_port": 88, "process": "lsass", "remote_hostname": f"dc01.{DOMAIN}"}] + list(connections),
            "connectivity_tests": [{"target": f"dc01.{DOMAIN}", "port": 389, "success": True, "latency_ms": 0.9, "purpose": "Domain controller LDAP"}, {"target": f"dc01.{DOMAIN}", "port": 88, "success": True, "latency_ms": 0.8, "purpose": "Kerberos"}] + list(probes),
            "hosts_file_entries": list(hosts_entries),
            "firewall_profiles": {"Domain": True, "Private": True, "Public": True},
        },
        "dns": {
            "primary_suffix": DOMAIN,
            "search_suffixes": [DOMAIN, "example.com"],
            "servers": [DC1, DC2],
            "resolution_tests": [{"name": f"{n}.{DOMAIN}", "resolved": True, "addresses": [f"10.10.{i}.{10 + i}"]} for i, n in enumerate(dns_tests)],
        },
        "identity": {
            "domain_joined": True,
            "domain": DOMAIN,
            "ad_site": "London",
            "domain_controller": f"dc01.{DOMAIN}",
            "secure_channel_ok": secure_channel,
            "kerberos_tgt_ok": True,
            "time_source": f"dc01.{DOMAIN}",
            "time_skew_seconds": skew,
            "spns": [f"HOST/{hostname.upper()}", f"HOST/{hostname}.{DOMAIN}"] + list(spns),
        },
        "applications": [_app(*a) for a in COMMON_APPS] + [_app(*a) for a in apps],
        "services": [_svc(*s) for s in BASE_SERVICES + VMWARE] + [_svc(*s) for s in services],
        "scheduled_tasks": [{"name": "GoogleUpdateTaskMachineCore", "path": "\\", "state": "Ready", "run_as": "SYSTEM", "last_result": 0, "enabled": True}] + list(tasks),
        "service_accounts": list(accounts),
        "roles_features": ["FileAndStorage-Services", "Storage-Services"] + list(features),
        "certificates": [{"subject": f"CN={hostname}.{DOMAIN}", "thumbprint": (hostname.upper().replace("-", "") + "A1B2C3D4E5F60718293A4B5C6D7E8F90")[:40], "not_after": (collected + timedelta(days=300)).isoformat(), "store": "LocalMachine\\My", "has_private_key": True}] + list(certs),
        "shares": [{"name": "ADMIN$", "path": "C:\\Windows"}, {"name": "C$", "path": "C:\\"}] + list(shares),
        "performance": perf or {"sample_window_minutes": 10080, "cpu_avg_pct": 22.0, "cpu_p95_pct": 48.0, "memory_avg_pct": 61.0, "disk_latency_ms": 4.2, "network_mbps": 35.0},
        "event_logs": [_evt("System", 10016, "Warning", "DistributedCOM", "The application-specific permission settings do not grant Local Activation permission...", 42, 30)] + list(events),
    }


def target_from(source: dict, *, ip: str, instance_id: str, days_ago: float = 0.1, cores=None, memory=None, perf=None) -> dict:
    """A clean migration: what a healthy EC2 replica looks like."""
    t = copy.deepcopy(source)
    collected = _now() - timedelta(days=days_ago)
    t["collected_at"] = collected.isoformat()
    t["collector_version"] = "1.4.0"
    t["role"] = "target"
    t["server"].update({"location": "eu-west-2", "instance_id": instance_id, "ip_addresses": [ip]})
    t["os"]["last_boot"] = (collected - timedelta(hours=6)).isoformat()
    t["hardware"].update({"manufacturer": "Amazon EC2", "model": "m6i.xlarge", "cpu_cores": cores or t["hardware"]["cpu_cores"], "memory_gb": memory or t["hardware"]["memory_gb"]})
    t["network"]["adapters"] = [{"name": "Ethernet", "ip_addresses": [ip], "gateway": ip.rsplit(".", 1)[0] + ".1", "dns_servers": [DC1, DC2], "dhcp_enabled": True, "mac_address": "0A:1B:2C:3D:4E:5F"}]
    t["services"] = [s for s in t["services"] if s["name"] != "VMTools"] + [_svc(*s) for s in AWS_SERVICES]
    t["applications"] = [a for a in t["applications"] if a["name"] != "VMware Tools"] + [_app(*a) for a in AWS_APPS]
    t["identity"]["time_skew_seconds"] = 0.3
    if perf:
        t["performance"] = perf
    t["event_logs"] = [e | {"time_created": (collected - timedelta(hours=1)).isoformat()} for e in t["event_logs"]]
    return t


# --------------------------------------------------------------------------------------
# Servers
# --------------------------------------------------------------------------------------

PAYROLL_SVC = ("PayrollService", "Contoso Payroll Engine", "Running", "Auto", "CORP\\svc_payroll")
PAYROLL_SYNC_TASK = {"name": "Payroll-NightlyExport", "path": "\\Contoso\\", "state": "Ready", "run_as": "CORP\\svc_payroll", "last_result": 0, "enabled": True}


def payroll() -> tuple[dict, dict, dict]:
    src = source_baseline(
        "app-payroll01",
        "Microsoft Windows Server 2016 Datacenter",
        "10.0.14393",
        "10.10.4.21",
        services=[PAYROLL_SVC, ("W3SVC", "World Wide Web Publishing Service", "Running", "Auto", "LocalSystem"), ("WAS", "Windows Process Activation Service", "Running", "Manual", "LocalSystem")],
        apps=[("Contoso Payroll", "8.2.1", "Contoso Ltd"), ("Microsoft ODBC Driver 17 for SQL Server", "17.10.5.1", "Microsoft Corporation")],
        tasks=[PAYROLL_SYNC_TASK],
        accounts=[{"account": "CORP\\svc_payroll", "type": "domain", "used_by": ["PayrollService", "Payroll-NightlyExport"]}],
        ports=[{"port": 443, "protocol": "TCP", "process": "System (http.sys)"}, {"port": 8443, "protocol": "TCP", "process": "PayrollService"}],
        connections=[{"remote_address": "10.10.6.40", "remote_port": 1433, "process": "PayrollService", "remote_hostname": f"sql-prd01.{DOMAIN}"}, {"remote_address": "10.10.7.15", "remote_port": 445, "process": "PayrollService", "remote_hostname": None}],
        probes=[{"target": f"sql-prd01.{DOMAIN}", "port": 1433, "success": True, "latency_ms": 1.1, "purpose": "Payroll database (PayrollService)"}],
        spns=["HTTP/payroll.corp.example.com"],
        features=["Web-Server", "Web-Asp-Net45"],
    )
    tgt = target_from(src, ip="10.20.4.21", instance_id="i-0a1b2c3d4e5f60001")
    tgt["network"]["adapters"][0]["dns_servers"] = [AWS_DNS]
    tgt["dns"]["servers"] = [AWS_DNS]
    tgt["dns"]["search_suffixes"] = ["eu-west-2.compute.internal"]
    for t in tgt["dns"]["resolution_tests"]:
        t["resolved"] = False
        t["addresses"] = []
    tgt["identity"].update({"secure_channel_ok": False, "kerberos_tgt_ok": False})
    for s in tgt["services"]:
        if s["name"] == "PayrollService":
            s["status"] = "Stopped"
    for task in tgt["scheduled_tasks"]:
        if task["name"] == "Payroll-NightlyExport":
            task["last_result"] = -2147023570  # 0x8007052E logon failure
    tgt["network"]["listening_ports"] = [p for p in tgt["network"]["listening_ports"] if p["port"] != 8443]
    for p in tgt["network"]["connectivity_tests"]:
        if p["target"].startswith("sql-prd01"):
            p["success"] = False
            p["purpose"] = "Payroll database (PayrollService) - name resolution"
    tgt["event_logs"] += [
        _evt("System", 1014, "Warning", "Microsoft-Windows-DNS-Client", f"Name resolution for the name _ldap._tcp.dc._msdcs.{DOMAIN} timed out after none of the configured DNS servers responded.", 58, 1),
        _evt("System", 5719, "Error", "NETLOGON", "This computer was not able to set up a secure session with a domain controller in domain CORP due to the following: There are currently no logon servers available to service the logon request.", 14, 1),
        _evt("System", 7000, "Error", "Service Control Manager", "The Contoso Payroll Engine service failed to start due to the following error: The service did not start due to a logon failure.", 6, 1),
        _evt("System", 7038, "Error", "Service Control Manager", "The PayrollService service was unable to log on as CORP\\svc_payroll with the currently configured password due to the following error: There are currently no logon servers available to service the logon request.", 6, 1),
        _evt("System", 1129, "Error", "Microsoft-Windows-GroupPolicy", "The processing of Group Policy failed because of lack of network connectivity to a domain controller.", 9, 1),
    ]
    meta = {"application": "Payroll", "wave": "Wave 1", "owner": "HR Systems", "mgn_source_server_id": "s-3f2a9c1e7b6d40001"}
    return src, tgt, meta


def sql_report() -> tuple[dict, dict, dict]:
    src = source_baseline(
        "sql-report01",
        "Microsoft Windows Server 2016 Standard",
        "10.0.14393",
        "10.10.6.52",
        services=[("MSSQLSERVER", "SQL Server (MSSQLSERVER)", "Running", "Auto", "CORP\\svc_sqlrpt"), ("SQLSERVERAGENT", "SQL Server Agent (MSSQLSERVER)", "Running", "Auto", "CORP\\svc_sqlrpt"), ("SQLBrowser", "SQL Server Browser", "Stopped", "Disabled", "NT AUTHORITY\\LocalService"), ("ReportServer", "SQL Server Reporting Services", "Running", "Auto", "CORP\\svc_ssrs")],
        apps=[("Microsoft SQL Server 2016 (64-bit)", "13.0.7029.3", "Microsoft Corporation"), ("SQL Server Reporting Services", "13.0.7029.3", "Microsoft Corporation")],
        accounts=[{"account": "CORP\\svc_sqlrpt", "type": "domain", "used_by": ["MSSQLSERVER", "SQLSERVERAGENT"]}, {"account": "CORP\\svc_ssrs", "type": "domain", "used_by": ["ReportServer"]}],
        ports=[{"port": 1433, "protocol": "TCP", "process": "sqlservr"}, {"port": 80, "protocol": "TCP", "process": "ReportServer"}],
        spns=["MSSQLSvc/sql-report01.corp.example.com:1433", "HTTP/reports.corp.example.com"],
        cores=8,
        memory=64,
        perf={"sample_window_minutes": 10080, "cpu_avg_pct": 31.0, "cpu_p95_pct": 72.0, "memory_avg_pct": 83.0, "disk_latency_ms": 3.1, "network_mbps": 80.0},
        disks=[{"drive": "C:", "size_gb": 120, "free_gb": 38.0, "filesystem": "NTFS", "is_system": True}, {"drive": "E:", "size_gb": 800, "free_gb": 210.0, "filesystem": "NTFS"}, {"drive": "F:", "size_gb": 200, "free_gb": 150.0, "filesystem": "NTFS"}],
        tasks=[{"name": "SSRS-SubscriptionCleanup", "path": "\\Microsoft\\SQL\\", "state": "Ready", "run_as": "CORP\\svc_ssrs", "last_result": 0, "enabled": True}],
        days_ago=18,
    )
    src["identity"]["time_source"] = "VM IC Time Synchronization Provider"
    tgt = target_from(src, ip="10.20.6.52", instance_id="i-0a1b2c3d4e5f60002", perf={"sample_window_minutes": 1440, "cpu_avg_pct": 34.0, "cpu_p95_pct": 70.0, "memory_avg_pct": 79.0, "disk_latency_ms": 11.8, "network_mbps": 74.0})
    tgt["identity"].update({"time_source": "Local CMOS Clock", "time_skew_seconds": 547.0, "kerberos_tgt_ok": False})
    for s in tgt["services"]:
        if s["name"] in ("SQLSERVERAGENT", "ReportServer"):
            s["status"] = "Stopped"
    tgt["network"]["listening_ports"] = [p for p in tgt["network"]["listening_ports"] if p["port"] != 80]
    for task in tgt["scheduled_tasks"]:
        if task["name"] == "SSRS-SubscriptionCleanup":
            task["last_result"] = -2147023570
    tgt["event_logs"] += [
        _evt("System", 129, "Warning", "Microsoft-Windows-Time-Service", "NtpClient was unable to set a domain peer to use as a time source because of discovery error. NtpClient will try again in 15 minutes.", 24, 1),
        _evt("System", 36, "Warning", "Microsoft-Windows-Time-Service", "The time service has not synchronized the system time for 86400 seconds because none of the time service providers provided a usable time stamp.", 3, 1),
        _evt("System", 4, "Error", "Microsoft-Windows-Security-Kerberos", "The Kerberos client received a KRB_AP_ERR_SKEW error from the server dc01$. The time difference between the client and the server is too large.", 31, 1),
        _evt("System", 7000, "Error", "Service Control Manager", "The SQL Server Agent (MSSQLSERVER) service failed to start due to the following error: The service did not start due to a logon failure.", 4, 1),
        _evt("System", 7038, "Error", "Service Control Manager", "The ReportServer service was unable to log on as CORP\\svc_ssrs with the currently configured password: The time difference between the client and the server is too large.", 4, 1),
        _evt("System", 153, "Warning", "disk", "The IO operation at logical block address 0x1a2b3c for Disk 1 was retried.", 12, 3),
    ]
    meta = {"application": "Finance Reporting", "wave": "Wave 1", "owner": "Finance BI", "mgn_source_server_id": "s-3f2a9c1e7b6d40002"}
    return src, tgt, meta


def file_server() -> tuple[dict, dict, dict]:
    src = source_baseline(
        "file-srv03",
        "Microsoft Windows Server 2012 R2 Standard",
        "6.3.9600",
        "10.10.7.15",
        services=[("VeeamAgent", "Veeam Agent for Microsoft Windows", "Running", "Auto", "LocalSystem"), ("DFSR", "DFS Replication", "Running", "Auto", "LocalSystem")],
        apps=[("Veeam Agent for Microsoft Windows", "6.1.0.349", "Veeam Software Group GmbH")],
        shares=[{"name": "Finance", "path": "D:\\Shares\\Finance"}, {"name": "HR", "path": "D:\\Shares\\HR"}, {"name": "Public", "path": "D:\\Shares\\Public"}],
        ports=[{"port": 445, "protocol": "TCP", "process": "System"}, {"port": 6160, "protocol": "TCP", "process": "VeeamAgent"}],
        connections=[{"remote_address": "10.10.9.30", "remote_port": 10005, "process": "VeeamAgent", "remote_hostname": None}],
        probes=[{"target": f"backup01.{DOMAIN}", "port": 10005, "success": True, "latency_ms": 1.4, "purpose": "Veeam backup repository (VeeamAgent)"}, {"target": f"print01.{DOMAIN}", "port": 445, "success": True, "latency_ms": 1.2, "purpose": "Print server"}],
        hosts_entries=["10.10.9.30    backup01-legacy"],
        disks=[{"drive": "C:", "size_gb": 80, "free_gb": 19.0, "filesystem": "NTFS", "is_system": True}, {"drive": "D:", "size_gb": 2048, "free_gb": 380.0, "filesystem": "NTFS"}],
        days_ago=25,
    )
    tgt = target_from(src, ip="10.20.7.15", instance_id="i-0a1b2c3d4e5f60003")
    for p in tgt["network"]["connectivity_tests"]:
        if p["target"].startswith("backup01"):
            p["success"] = False
    tgt["network"]["firewall_profiles"]["Public"] = False
    tgt["event_logs"] += [
        _evt("Application", 190, "Error", "Veeam Agent", "Job FILE-SRV03 Daily failed: Unable to connect to backup repository backup01.corp.example.com:10005. A connection attempt failed because the connected party did not properly respond.", 2, 4),
    ]
    meta = {"application": "Corporate File Services", "wave": "Wave 1", "owner": "Infrastructure", "mgn_source_server_id": "s-3f2a9c1e7b6d40003"}
    return src, tgt, meta


def web_portal() -> tuple[dict, dict, dict]:
    src = source_baseline(
        "web-portal02",
        "Microsoft Windows Server 2019 Datacenter",
        "10.0.17763",
        "10.10.4.32",
        services=[("W3SVC", "World Wide Web Publishing Service", "Running", "Auto", "LocalSystem"), ("WAS", "Windows Process Activation Service", "Running", "Manual", "LocalSystem")],
        apps=[("Microsoft .NET Framework 4.8", "4.8.03761", "Microsoft Corporation"), ("IIS URL Rewrite Module 2", "7.2.1993", "Microsoft Corporation")],
        ports=[{"port": 443, "protocol": "TCP", "process": "System (http.sys)"}],
        features=["Web-Server"],
        days_ago=12,
    )
    tgt = target_from(src, ip="10.20.4.32", instance_id="i-0a1b2c3d4e5f60004", perf={"sample_window_minutes": 1440, "cpu_avg_pct": 18.0, "cpu_p95_pct": 41.0, "memory_avg_pct": 55.0, "disk_latency_ms": 1.9, "network_mbps": 31.0})
    meta = {"application": "Customer Portal", "wave": "Wave 1", "owner": "Digital", "mgn_source_server_id": "s-3f2a9c1e7b6d40004"}
    return src, tgt, meta


def legacy_app() -> dict:
    return source_baseline(
        "app-legacy04",
        "Microsoft Windows Server 2008 R2 Enterprise",
        "6.1.7601",
        "10.10.4.44",
        services=[("LegacyInvoiceSvc", "Invoice Processor", "Running", "Auto", "CORP\\svc_invoice"), ("MSMQ", "Message Queuing", "Running", "Auto", "NT AUTHORITY\\NetworkService"), ("LegacyFaxSvc", "Fax Gateway", "Stopped", "Auto", "LocalSystem")],
        apps=[("Invoice Processor", "3.1", "In-house"), ("Crystal Reports Runtime", "13.0.4", "SAP")],
        tasks=[{"name": "Invoice-Archive", "path": "\\", "state": "Ready", "run_as": "CORP\\svc_invoice", "last_result": 2147942402, "enabled": True}],
        accounts=[{"account": "CORP\\svc_invoice", "type": "domain", "used_by": ["LegacyInvoiceSvc", "Invoice-Archive"]}],
        connections=[{"remote_address": "10.10.6.40", "remote_port": 1433, "process": "LegacyInvoiceSvc", "remote_hostname": None}, {"remote_address": "10.10.8.12", "remote_port": 1414, "process": "LegacyInvoiceSvc", "remote_hostname": None}],
        probes=[{"target": "mq-legacy.corp.example.com", "port": 1414, "success": False, "latency_ms": None, "purpose": "IBM MQ"}],
        dns_tests=("dc01", "sql-prd01", "mq-legacy"),
        certs=[{"subject": "CN=invoice-api.corp.example.com", "thumbprint": "9F8E7D6C5B4A39281706F5E4D3C2B1A098765432", "not_after": (_now() - timedelta(days=40)).isoformat(), "store": "LocalMachine\\My", "has_private_key": True}],
        disks=[{"drive": "C:", "size_gb": 60, "free_gb": 2.9, "filesystem": "NTFS", "is_system": True}],
        pending_reboot=True,
        static_dns=True,
        hosts_entries=["10.10.6.40   sqlinvoice", "10.10.8.12   mqhost"],
        skew=212.0,
        perf={"sample_window_minutes": 10080, "cpu_avg_pct": 64.0, "cpu_p95_pct": 93.0, "memory_avg_pct": 88.0, "disk_latency_ms": 9.5, "network_mbps": 12.0},
        events=[_evt("Application", 1000, "Error", "Application Error", "Faulting application name: InvoiceProc.exe, version: 3.1.0.0, exception code 0xc0000005", 17, 20)],
        memory=8,
        cores=2,
        days_ago=9,
    ) | {}


def legacy_dns_fix(b: dict) -> dict:
    b["dns"]["resolution_tests"][-1]["resolved"] = False
    b["dns"]["resolution_tests"][-1]["addresses"] = []
    return b


def cluster_node() -> dict:
    return source_baseline(
        "clu-sql05",
        "Microsoft Windows Server 2016 Datacenter",
        "10.0.14393",
        "10.10.6.65",
        services=[("ClusSvc", "Cluster Service", "Running", "Auto", "LocalSystem"), ("MSSQLSERVER", "SQL Server (MSSQLSERVER)", "Running", "Auto", "CORP\\svc_sqlclu")],
        apps=[("Microsoft SQL Server 2017 (64-bit)", "14.0.3465.1", "Microsoft Corporation")],
        accounts=[{"account": "CORP\\svc_sqlclu", "type": "domain", "used_by": ["MSSQLSERVER"]}],
        features=["Failover-Clustering", "RSAT-Clustering"],
        ports=[{"port": 1433, "protocol": "TCP", "process": "sqlservr"}, {"port": 3343, "protocol": "UDP", "process": "clussvc"}],
        spns=["MSSQLSvc/sqlclu-listener.corp.example.com:1433"],
        cores=16,
        memory=128,
        days_ago=8,
    )


def batch_server() -> dict:
    return source_baseline(
        "app-batch06",
        "Microsoft Windows Server 2019 Standard",
        "10.0.17763",
        "10.10.4.56",
        services=[("BatchScheduler", "Contoso Batch Scheduler", "Running", "Auto", "CORP\\gmsa_batch$")],
        apps=[("Contoso Batch Scheduler", "2.4.0", "Contoso Ltd")],
        accounts=[{"account": "CORP\\gmsa_batch$", "type": "gmsa", "used_by": ["BatchScheduler"]}],
        connections=[{"remote_address": "10.10.6.40", "remote_port": 1433, "process": "BatchScheduler", "remote_hostname": f"sql-prd01.{DOMAIN}"}],
        days_ago=6,
    )


def intranet() -> dict:
    return source_baseline(
        "web-intra07",
        "Microsoft Windows Server 2022 Datacenter",
        "10.0.20348",
        "10.10.4.67",
        services=[("W3SVC", "World Wide Web Publishing Service", "Running", "Auto", "LocalSystem")],
        apps=[("Microsoft .NET 8.0 Hosting Bundle", "8.0.4", "Microsoft Corporation")],
        certs=[{"subject": "CN=intranet.corp.example.com", "thumbprint": "1A2B3C4D5E6F708192A3B4C5D6E7F80912345678", "not_after": (_now() + timedelta(days=12)).isoformat(), "store": "LocalMachine\\My", "has_private_key": True}],
        shares=[{"name": "WebContent", "path": "D:\\inetpub\\content"}],
        features=["Web-Server"],
        days_ago=5,
    )


def migrated_servers():
    return [payroll(), sql_report(), file_server(), web_portal()]


def premigration_servers():
    return [
        (legacy_dns_fix(legacy_app()), {"application": "Invoice Processing", "wave": "Wave 3", "owner": "Finance Ops"}),
        (cluster_node(), {"application": "Core SQL Cluster", "wave": "Wave 4", "owner": "Data Platform"}),
        (batch_server(), {"application": "Batch Scheduling", "wave": "Wave 2", "owner": "Integration", "stage": "replicating"}),
        (intranet(), {"application": "Intranet", "wave": "Wave 2", "owner": "Digital"}),
    ]
