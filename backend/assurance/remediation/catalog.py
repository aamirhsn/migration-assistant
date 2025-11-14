"""Catalogue of approved remediation runbooks.

Only runbooks in this catalogue can ever be executed. Each one is reviewed PowerShell with
typed, regex-validated parameters; the AI layer can *recommend* a runbook and fill its
parameters, but it cannot change the script. Free-form commands suggested by the model are
shown to engineers as guidance and are never executed (see ``policy.py``).

Secrets (service account passwords, domain join credentials) are never passed as
parameters. Runbooks receive a Secrets Manager secret *id* and read the value on the
instance using the instance profile, so the secret never transits the platform or its logs.

In AWS mode each runbook maps to an SSM Command document deployed by
``infra/template.yaml`` (``ssm_document``). In local mode the simulated executor applies
the documented effect to the target baseline so the demo can show post-remediation
validation.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class RunbookParameter:
    name: str
    description: str
    pattern: str  # full-match regex; the only defence that matters against injection
    example: str


@dataclass(frozen=True)
class Runbook:
    id: str
    title: str
    description: str
    category: str
    risk: str  # low | medium | high
    ssm_document: str
    script: str
    parameters: tuple[RunbookParameter, ...] = ()
    requires_reboot: bool = False
    revalidate_checks: tuple[str, ...] = ()
    min_approvals: int = 1
    tags: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "risk": self.risk,
            "ssm_document": self.ssm_document,
            "script": self.script,
            "parameters": [p.__dict__ for p in self.parameters],
            "requires_reboot": self.requires_reboot,
            "revalidate_checks": list(self.revalidate_checks),
            "min_approvals": self.min_approvals,
        }


SERVICE_NAME = RunbookParameter("ServiceName", "Windows service short name", r"[A-Za-z0-9_.\-$]{1,80}", "W3SVC")
SECRET_ID = RunbookParameter(
    "SecretId",
    "Secrets Manager secret name or ARN holding the credential",
    r"(arn:aws[a-z\-]*:secretsmanager:[a-z0-9\-]+:\d{12}:secret:)?[A-Za-z0-9/_+=.@\-]{1,256}",
    "migration/svc-accounts/svc_payroll",
)
IPV4_LIST = RunbookParameter(
    "DnsServers",
    "Comma separated IPv4 resolver addresses",
    r"((25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3})(,((25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3})){0,3}",
    "10.20.0.10,10.20.0.11",
)
INTERFACE = RunbookParameter("InterfaceAlias", "Network adapter alias", r"[A-Za-z0-9 _\-]{1,64}", "Ethernet")


RUNBOOKS: dict[str, Runbook] = {
    rb.id: rb
    for rb in [
        Runbook(
            id="RB-SERVICE-RESTART",
            title="Restart Windows service",
            description="Starts a stopped service and its dependencies, waits for Running.",
            category="services",
            risk="low",
            ssm_document="MA-RestartService",
            parameters=(SERVICE_NAME,),
            revalidate_checks=("services", "listening_ports"),
            script=(
                "$ErrorActionPreference = 'Stop'\n"
                "$svc = Get-Service -Name '{{ServiceName}}'\n"
                "Start-Service -InputObject $svc\n"
                "$svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(60))\n"
                "Get-Service -Name '{{ServiceName}}' | Select-Object Name, Status, StartType | ConvertTo-Json"
            ),
        ),
        Runbook(
            id="RB-SERVICE-ACCOUNT-RESET",
            title="Reset service logon credentials from Secrets Manager",
            description="Re-applies the service account password stored in Secrets Manager and "
            "grants SeServiceLogonRight, then restarts the service.",
            category="identity",
            risk="medium",
            ssm_document="MA-ResetServiceCredential",
            parameters=(SERVICE_NAME, SECRET_ID),
            revalidate_checks=("services",),
            script=(
                "$ErrorActionPreference = 'Stop'\n"
                "# Secret JSON: {\"username\": \"DOMAIN\\\\svc\", \"password\": \"...\"}; read with the instance role\n"
                "$s = (Get-SECSecretValue -SecretId '{{SecretId}}').SecretString | ConvertFrom-Json\n"
                "$svc = Get-CimInstance Win32_Service -Filter \"Name='{{ServiceName}}'\"\n"
                "$r = Invoke-CimMethod -InputObject $svc -MethodName Change -Arguments @{StartName=$s.username; StartPassword=$s.password}\n"
                "if ($r.ReturnValue -ne 0) { throw \"Change failed: $($r.ReturnValue)\" }\n"
                "Restart-Service -Name '{{ServiceName}}' -Force\n"
                "Get-Service -Name '{{ServiceName}}' | Select-Object Name, Status | ConvertTo-Json"
            ),
        ),
        Runbook(
            id="RB-SECURE-CHANNEL-REPAIR",
            title="Repair domain secure channel",
            description="Resets the computer account password against a domain controller using "
            "a domain credential from Secrets Manager.",
            category="identity",
            risk="medium",
            ssm_document="MA-RepairSecureChannel",
            parameters=(SECRET_ID,),
            revalidate_checks=("identity", "services"),
            script=(
                "$ErrorActionPreference = 'Stop'\n"
                "$s = (Get-SECSecretValue -SecretId '{{SecretId}}').SecretString | ConvertFrom-Json\n"
                "$cred = New-Object PSCredential($s.username, (ConvertTo-SecureString $s.password -AsPlainText -Force))\n"
                "$ok = Test-ComputerSecureChannel -Repair -Credential $cred\n"
                "klist purge -li 0x3e7 | Out-Null\n"
                "@{ secure_channel_ok = (Test-ComputerSecureChannel) } | ConvertTo-Json"
            ),
        ),
        Runbook(
            id="RB-TIME-RESYNC",
            title="Resynchronise time with domain hierarchy",
            description="Configures W32Time to sync from the domain hierarchy and forces a resync.",
            category="identity",
            risk="low",
            ssm_document="MA-TimeResync",
            revalidate_checks=("identity",),
            script=(
                "w32tm /config /syncfromflags:domhier /update\n"
                "Restart-Service w32time\n"
                "w32tm /resync /force\n"
                "w32tm /query /status"
            ),
        ),
        Runbook(
            id="RB-DNS-SET-SERVERS",
            title="Set DNS client resolvers",
            description="Sets the DNS server list on an adapter (e.g. to the domain controllers or "
            "a Route 53 Resolver outbound endpoint) and re-registers the host record.",
            category="dns",
            risk="medium",
            ssm_document="MA-SetDnsServers",
            parameters=(INTERFACE, IPV4_LIST),
            revalidate_checks=("dns", "identity", "connectivity"),
            script=(
                "$ErrorActionPreference = 'Stop'\n"
                "Set-DnsClientServerAddress -InterfaceAlias '{{InterfaceAlias}}' -ServerAddresses ('{{DnsServers}}' -split ',')\n"
                "Clear-DnsClientCache\n"
                "Register-DnsClient\n"
                "Get-DnsClientServerAddress -InterfaceAlias '{{InterfaceAlias}}' -AddressFamily IPv4 | ConvertTo-Json"
            ),
        ),
        Runbook(
            id="RB-DNS-FLUSH-REGISTER",
            title="Flush DNS cache and re-register",
            description="Clears the resolver cache and re-registers the host A/PTR records.",
            category="dns",
            risk="low",
            ssm_document="MA-DnsFlushRegister",
            revalidate_checks=("dns",),
            script="Clear-DnsClientCache\nRegister-DnsClient\nipconfig /registerdns",
        ),
        Runbook(
            id="RB-DISK-CLEANUP",
            title="Clean temporary files and component store",
            description="Removes temp files older than 7 days and runs DISM component cleanup.",
            category="storage",
            risk="low",
            ssm_document="MA-DiskCleanup",
            revalidate_checks=(),
            script=(
                "Get-ChildItem $env:windir\\Temp, $env:TEMP -Recurse -Force -ErrorAction SilentlyContinue |"
                " Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-7) } | Remove-Item -Force -Recurse -ErrorAction SilentlyContinue\n"
                "Dism.exe /Online /Cleanup-Image /StartComponentCleanup\n"
                "Get-Volume -DriveLetter C | Select-Object SizeRemaining, Size | ConvertTo-Json"
            ),
        ),
        Runbook(
            id="RB-COLLECT-BASELINE",
            title="Re-collect operational baseline",
            description="Runs the baseline collector and uploads the JSON snapshot to S3.",
            category="discovery",
            risk="low",
            ssm_document="MA-CollectBaseline",
            revalidate_checks=(),
            script=(
                "$ErrorActionPreference = 'Stop'\n"
                "$dir = Join-Path $env:ProgramData 'MigrationAssurance'\n"
                "New-Item -ItemType Directory -Path $dir -Force | Out-Null\n"
                "$bucket = (Get-SSMParameter -Name '/migration-assurance/snapshot-bucket').Value\n"
                "Read-S3Object -BucketName $bucket -Key 'collector/Collect-ServerBaseline.ps1' -File (Join-Path $dir 'Collect-ServerBaseline.ps1') | Out-Null\n"
                "& (Join-Path $dir 'Collect-ServerBaseline.ps1') -Role target -UploadToS3 -Bucket $bucket"
            ),
        ),
    ]
}


def get_runbook(runbook_id: str) -> Runbook | None:
    return RUNBOOKS.get(runbook_id)


def list_runbooks() -> list[dict]:
    return [rb.to_dict() for rb in RUNBOOKS.values()]
