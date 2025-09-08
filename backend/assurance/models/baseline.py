"""Operational baseline schema.

This is the contract between the PowerShell collector (collector/Collect-ServerBaseline.ps1)
and the platform. The same schema is used for the on-premises *source* server and the
migrated EC2 *target* instance so the two can be compared field by field.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "1.0"


class _Model(BaseModel):
    # The collector may add fields before the platform knows about them; keep them.
    model_config = ConfigDict(extra="allow", populate_by_name=True)


class BaselineRole(str, Enum):
    SOURCE = "source"
    TARGET = "target"


class ServerIdentity(_Model):
    hostname: str
    fqdn: str | None = None
    domain: str | None = None
    environment: str | None = None  # e.g. production, uat
    location: str | None = None  # data centre / AWS region
    instance_id: str | None = None  # EC2 instance id for targets
    ip_addresses: list[str] = Field(default_factory=list)


class OperatingSystem(_Model):
    caption: str  # "Microsoft Windows Server 2016 Datacenter"
    version: str  # "10.0.14393"
    build: str | None = None
    architecture: str = "64-bit"
    install_date: datetime | None = None
    last_boot: datetime | None = None
    timezone: str | None = None
    locale: str | None = None
    activation_status: str | None = None
    pending_reboot: bool = False


class Disk(_Model):
    drive: str
    size_gb: float
    free_gb: float
    filesystem: str | None = None
    is_system: bool = False


class Hardware(_Model):
    manufacturer: str | None = None
    model: str | None = None
    cpu_cores: int | None = None
    memory_gb: float | None = None
    firmware: str | None = None  # BIOS / UEFI
    disks: list[Disk] = Field(default_factory=list)


class NetworkAdapter(_Model):
    name: str
    ip_addresses: list[str] = Field(default_factory=list)
    gateway: str | None = None
    dns_servers: list[str] = Field(default_factory=list)
    dhcp_enabled: bool = False
    mac_address: str | None = None


class ListeningPort(_Model):
    port: int
    protocol: str = "TCP"
    process: str | None = None


class Connection(_Model):
    remote_address: str
    remote_port: int
    process: str | None = None
    remote_hostname: str | None = None


class ConnectivityTest(_Model):
    """A probe the collector runs to a known dependency (DC, DB, file share...)."""

    target: str
    port: int
    success: bool
    latency_ms: float | None = None
    purpose: str | None = None


class Network(_Model):
    adapters: list[NetworkAdapter] = Field(default_factory=list)
    listening_ports: list[ListeningPort] = Field(default_factory=list)
    established_connections: list[Connection] = Field(default_factory=list)
    connectivity_tests: list[ConnectivityTest] = Field(default_factory=list)
    hosts_file_entries: list[str] = Field(default_factory=list)
    firewall_profiles: dict[str, bool] = Field(default_factory=dict)


class DnsResolution(_Model):
    name: str
    resolved: bool
    addresses: list[str] = Field(default_factory=list)


class Dns(_Model):
    primary_suffix: str | None = None
    search_suffixes: list[str] = Field(default_factory=list)
    servers: list[str] = Field(default_factory=list)
    resolution_tests: list[DnsResolution] = Field(default_factory=list)


class Identity(_Model):
    domain_joined: bool = False
    domain: str | None = None
    ad_site: str | None = None
    domain_controller: str | None = None
    secure_channel_ok: bool | None = None
    kerberos_tgt_ok: bool | None = None
    time_source: str | None = None
    time_skew_seconds: float | None = None
    spns: list[str] = Field(default_factory=list)


class Application(_Model):
    name: str
    version: str | None = None
    publisher: str | None = None


class Service(_Model):
    name: str
    display_name: str | None = None
    status: str  # Running / Stopped
    start_mode: str  # Auto / Manual / Disabled
    account: str | None = None


class ScheduledTask(_Model):
    name: str
    path: str = "\\"
    state: str = "Ready"
    run_as: str | None = None
    last_result: int | None = None
    enabled: bool = True


class ServiceAccount(_Model):
    account: str
    type: str  # builtin | local | domain | gmsa
    used_by: list[str] = Field(default_factory=list)


class Certificate(_Model):
    subject: str
    thumbprint: str
    not_after: datetime
    store: str = "LocalMachine\\My"
    has_private_key: bool = False


class FileShare(_Model):
    name: str
    path: str


class Performance(_Model):
    sample_window_minutes: float | None = None
    cpu_avg_pct: float | None = None
    cpu_p95_pct: float | None = None
    memory_avg_pct: float | None = None
    disk_latency_ms: float | None = None
    network_mbps: float | None = None


class EventLogEntry(_Model):
    log: str  # System / Application / Security
    event_id: int
    level: str  # Critical / Error / Warning
    source: str
    time_created: datetime
    message: str
    count: int = 1


class ServerBaseline(_Model):
    schema_version: str = SCHEMA_VERSION
    collector_version: str | None = None
    collected_at: datetime
    role: BaselineRole = BaselineRole.SOURCE
    server: ServerIdentity
    os: OperatingSystem
    hardware: Hardware = Field(default_factory=Hardware)
    network: Network = Field(default_factory=Network)
    dns: Dns = Field(default_factory=Dns)
    identity: Identity = Field(default_factory=Identity)
    applications: list[Application] = Field(default_factory=list)
    services: list[Service] = Field(default_factory=list)
    scheduled_tasks: list[ScheduledTask] = Field(default_factory=list)
    service_accounts: list[ServiceAccount] = Field(default_factory=list)
    roles_features: list[str] = Field(default_factory=list)
    certificates: list[Certificate] = Field(default_factory=list)
    shares: list[FileShare] = Field(default_factory=list)
    performance: Performance = Field(default_factory=Performance)
    event_logs: list[EventLogEntry] = Field(default_factory=list)
