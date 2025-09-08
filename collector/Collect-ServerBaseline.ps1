<#
.SYNOPSIS
    Collects a structured operational baseline from a Windows Server for migration assurance.

.DESCRIPTION
    Read-only collector. Gathers OS, hardware, storage, network, DNS, Active Directory /
    Kerberos state, installed applications, services, scheduled tasks, service accounts,
    certificates, shares, performance counters and recent Windows Event Log errors, and
    writes a single JSON document matching the platform's baseline schema (v1.0).

    Run it on the on-premises source server before replication (-Role source) and on the
    migrated EC2 instance after cutover (-Role target). The two documents are compared by
    the platform.

    The collector makes no configuration changes. It needs local administrator rights to
    read some data (secure channel test, scheduled task principals, Security-relevant logs).

    Runs on Windows PowerShell 5.1 (Windows Server 2012 R2 and later; WMF 5.1 on 2008 R2).

.PARAMETER Role
    source (on-premises) or target (EC2).

.PARAMETER OutputPath
    Folder for the JSON file. Defaults to $env:ProgramData\MigrationAssurance\baselines.

.PARAMETER DependencyProbes
    Extra host:port pairs to test (e.g. 'sql-prd01.corp.example.com:1433'). Domain controllers
    for the computer's domain are always probed on 389 and 88.

.PARAMETER DnsNames
    Extra names to resolve. Domain controllers and probe targets are always included.

.PARAMETER PerfSampleSeconds
    Duration of the performance counter sample. Default 60.

.PARAMETER EventLogDays
    How far back to read event logs. Default 7.

.PARAMETER UploadToS3
    Upload the result to s3://<Bucket>/incoming/<hostname>/<role>/<timestamp>.json using the
    instance profile (requires AWS Tools for PowerShell: AWS.Tools.S3).

.PARAMETER Bucket
    S3 bucket for -UploadToS3. Defaults to the SSM parameter /migration-assurance/snapshot-bucket.

.EXAMPLE
    .\Collect-ServerBaseline.ps1 -Role source -DependencyProbes 'sql-prd01.corp.example.com:1433','backup01:10005'

.EXAMPLE
    # From AWS Systems Manager Run Command on the migrated instance
    .\Collect-ServerBaseline.ps1 -Role target -UploadToS3
#>
[CmdletBinding()]
param(
    [ValidateSet('source', 'target')]
    [string]$Role = 'source',
    [string]$OutputPath = (Join-Path $env:ProgramData 'MigrationAssurance\baselines'),
    [string[]]$DependencyProbes = @(),
    [string[]]$DnsNames = @(),
    [ValidateRange(5, 900)]
    [int]$PerfSampleSeconds = 60,
    [ValidateRange(1, 30)]
    [int]$EventLogDays = 7,
    [switch]$UploadToS3,
    [string]$Bucket,
    [string]$Environment
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$CollectorVersion = '1.4.0'
$script:Warnings = New-Object System.Collections.Generic.List[string]

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = [ordered]@{ ts = (Get-Date).ToUniversalTime().ToString('o'); level = $Level; event = $Message } | ConvertTo-Json -Compress
    Write-Verbose $line
    if ($Level -eq 'WARN') { $script:Warnings.Add($Message) }
}

# Runs a collection section; a failure in one section never aborts the whole baseline.
function Invoke-Section {
    param([string]$Name, [scriptblock]$Script, $Default = $null)
    try {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $result = & $Script
        Write-Log "section $Name completed in $($sw.ElapsedMilliseconds) ms"
        return $result
    } catch {
        Write-Log "section $Name failed: $($_.Exception.Message)" 'WARN'
        return $Default
    }
}

function ConvertTo-IsoDate($value) {
    if ($null -eq $value) { return $null }
    try { return ([datetime]$value).ToUniversalTime().ToString('o') } catch { return $null }
}

function Get-AccountType([string]$account) {
    if ([string]::IsNullOrWhiteSpace($account)) { return 'builtin' }
    $a = $account.ToLowerInvariant()
    if ($a -in @('localsystem', 'system', 'nt authority\system', 'nt authority\localservice', 'nt authority\local service',
                 'nt authority\networkservice', 'nt authority\network service') -or $a.StartsWith('nt service\')) { return 'builtin' }
    if ($a.EndsWith('$')) { return 'gmsa' }
    if ($a.StartsWith('.\') -or $a.StartsWith("$($env:COMPUTERNAME.ToLowerInvariant())\")) { return 'local' }
    if ($a.Contains('\') -or $a.Contains('@')) { return 'domain' }
    return 'local'
}

$now = (Get-Date).ToUniversalTime()
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
Write-Log "collecting $Role baseline for $($env:COMPUTERNAME)"

# --- Server identity ---------------------------------------------------------------------
$ipAddresses = Invoke-Section 'ip' {
    @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | ForEach-Object { $_.IPAddress })
} @()

$instanceId = $null
if ($Role -eq 'target') {
    $instanceId = Invoke-Section 'imds' {
        $token = Invoke-RestMethod -Method Put -Uri 'http://169.254.169.254/latest/api/token' -Headers @{ 'X-aws-ec2-metadata-token-ttl-seconds' = '60' } -TimeoutSec 2
        Invoke-RestMethod -Uri 'http://169.254.169.254/latest/meta-data/instance-id' -Headers @{ 'X-aws-ec2-metadata-token' = $token } -TimeoutSec 2
    }
}

$server = [ordered]@{
    hostname     = $env:COMPUTERNAME
    fqdn         = if ($cs.PartOfDomain) { "$($env:COMPUTERNAME).$($cs.Domain)".ToLowerInvariant() } else { $env:COMPUTERNAME }
    domain       = if ($cs.PartOfDomain) { $cs.Domain } else { $null }
    environment  = $Environment
    location     = $null
    instance_id  = $instanceId
    ip_addresses = $ipAddresses
}

# --- Operating system ----------------------------------------------------------------------
$pendingReboot = Invoke-Section 'pending_reboot' {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    $pending = [bool]($keys | Where-Object { Test-Path $_ })
    $pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)
    $pending -or [bool]$pfro
} $false

$activation = Invoke-Section 'activation' {
    $lic = Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" | Select-Object -First 1
    switch ($lic.LicenseStatus) { 1 { 'Licensed' } 0 { 'Unlicensed' } default { "Status$($lic.LicenseStatus)" } }
}

$osInfo = [ordered]@{
    caption           = $os.Caption.Trim()
    version           = $os.Version
    build             = $os.BuildNumber
    architecture      = $os.OSArchitecture
    install_date      = ConvertTo-IsoDate $os.InstallDate
    last_boot         = ConvertTo-IsoDate $os.LastBootUpTime
    timezone          = (Get-TimeZone).Id
    locale            = (Get-Culture).Name
    activation_status = $activation
    pending_reboot    = $pendingReboot
}

# --- Hardware & storage ----------------------------------------------------------------------
$hardware = Invoke-Section 'hardware' {
    $disks = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
        [ordered]@{
            drive      = $_.DeviceID
            size_gb    = [math]::Round($_.Size / 1GB, 1)
            free_gb    = [math]::Round($_.FreeSpace / 1GB, 1)
            filesystem = $_.FileSystem
            is_system  = ($_.DeviceID -eq $env:SystemDrive)
        }
    })
    $firmware = 'BIOS'
    try { if ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name PEFirmwareType -ErrorAction Stop).PEFirmwareType -eq 2) { $firmware = 'UEFI' } } catch { }
    [ordered]@{
        manufacturer = $cs.Manufacturer
        model        = $cs.Model
        cpu_cores    = [int]$cs.NumberOfLogicalProcessors
        memory_gb    = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
        firmware     = $firmware
        disks        = $disks
    }
} ([ordered]@{ disks = @() })

# --- Network -----------------------------------------------------------------------------------
$adapters = Invoke-Section 'adapters' {
    @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object {
        $name = (Get-CimInstance Win32_NetworkAdapter -Filter "Index=$($_.Index)").NetConnectionID
        [ordered]@{
            name         = $name
            ip_addresses = @($_.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
            gateway      = @($_.DefaultIPGateway)[0]
            dns_servers  = @($_.DNSServerSearchOrder)
            dhcp_enabled = [bool]$_.DHCPEnabled
            mac_address  = $_.MACAddress
        }
    })
} @()

$listening = Invoke-Section 'listening_ports' {
    $procs = @{}; Get-Process | ForEach-Object { $procs[[int]$_.Id] = $_.ProcessName }
    $tcp = Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notin @('127.0.0.1', '::1') } |
        Sort-Object LocalPort -Unique | ForEach-Object { [ordered]@{ port = [int]$_.LocalPort; protocol = 'TCP'; process = $procs[[int]$_.OwningProcess] } }
    @($tcp | Where-Object { $_.port -lt 49152 })  # ignore dynamic RPC range
} @()

$connections = Invoke-Section 'connections' {
    $procs = @{}; Get-Process | ForEach-Object { $procs[[int]$_.Id] = $_.ProcessName }
    $dnsCache = @{}
    try { Get-DnsClientCache | Where-Object { $_.Type -eq 1 } | ForEach-Object { $dnsCache[$_.Data] = $_.Entry } } catch { }
    @(Get-NetTCPConnection -State Established |
        Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0)' -and $_.RemotePort -lt 49152 } |
        Sort-Object RemoteAddress, RemotePort -Unique | ForEach-Object {
            [ordered]@{
                remote_address  = $_.RemoteAddress
                remote_port     = [int]$_.RemotePort
                process         = $procs[[int]$_.OwningProcess]
                remote_hostname = $dnsCache[$_.RemoteAddress]
            }
        })
} @()

# Dependency probes: DCs always, plus anything supplied.
$dc = $null
if ($cs.PartOfDomain) {
    $dc = Invoke-Section 'dc_locator' { (nltest /dsgetdc:$($cs.Domain) 2>$null | Select-String 'DC: \\\\(.+)').Matches[0].Groups[1].Value.Trim() }
}
$probeList = New-Object System.Collections.Generic.List[object]
if ($dc) {
    $probeList.Add(@{ target = $dc; port = 389; purpose = 'Domain controller LDAP' })
    $probeList.Add(@{ target = $dc; port = 88; purpose = 'Kerberos' })
}
foreach ($p in $DependencyProbes) {
    $parts = $p.Split(':')
    if ($parts.Count -eq 2 -and $parts[1] -match '^\d+$') { $probeList.Add(@{ target = $parts[0]; port = [int]$parts[1]; purpose = 'Declared dependency' }) }
    else { Write-Log "ignored invalid probe '$p'" 'WARN' }
}
$probes = @(foreach ($p in $probeList) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ok = $false
    try {
        $client = New-Object Net.Sockets.TcpClient
        $iar = $client.BeginConnect($p.target, $p.port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(3000) -and $client.Connected
        $client.Close()
    } catch { $ok = $false }
    [ordered]@{ target = $p.target; port = $p.port; success = $ok; latency_ms = if ($ok) { [math]::Round($sw.Elapsed.TotalMilliseconds, 1) } else { $null }; purpose = $p.purpose }
})

$hostsEntries = Invoke-Section 'hosts' {
    @(Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" | Where-Object { $_ -match '^\s*\d' } | ForEach-Object { $_.Trim() })
} @()

$firewall = Invoke-Section 'firewall' {
    $h = [ordered]@{}; Get-NetFirewallProfile | ForEach-Object { $h[$_.Name] = [bool]($_.Enabled -eq $true -or $_.Enabled -eq 1) }; $h
} ([ordered]@{})

# --- DNS -----------------------------------------------------------------------------------------
$dnsInfo = Invoke-Section 'dns' {
    $global = Get-DnsClientGlobalSetting
    $servers = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses }) | Select-Object -Unique
    $names = New-Object System.Collections.Generic.List[string]
    if ($cs.PartOfDomain) { $names.Add("_ldap._tcp.dc._msdcs.$($cs.Domain)") }
    foreach ($p in $probeList) { if ($p.target -notmatch '^\d+\.\d+\.\d+\.\d+$') { $names.Add($p.target) } }
    foreach ($n in $DnsNames) { $names.Add($n) }
    $tests = @(foreach ($n in ($names | Select-Object -Unique)) {
        try {
            $type = if ($n.StartsWith('_')) { 'SRV' } else { 'A' }
            $r = Resolve-DnsName -Name $n -Type $type -DnsOnly -QuickTimeout -ErrorAction Stop
            $addr = @($r | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
            if ($type -eq 'SRV') { $addr = @($r | Where-Object { $_.NameTarget } | ForEach-Object { $_.NameTarget }) }
            [ordered]@{ name = $n; resolved = $true; addresses = $addr }
        } catch { [ordered]@{ name = $n; resolved = $false; addresses = @() } }
    })
    [ordered]@{
        primary_suffix    = $cs.Domain
        search_suffixes   = @($global.SuffixSearchList)
        servers           = @($servers)
        resolution_tests  = $tests
    }
} ([ordered]@{ servers = @(); resolution_tests = @() })

# --- Identity: AD, Kerberos, time -------------------------------------------------------------------
$identity = Invoke-Section 'identity' {
    $secure = $null; $tgt = $null; $skew = $null; $spns = @(); $site = $null
    if ($cs.PartOfDomain) {
        try { $secure = [bool](Test-ComputerSecureChannel -ErrorAction Stop) } catch { $secure = $false }
        # A TGT for the machine account proves Kerberos works end to end.
        $klist = & klist.exe -li 0x3e7 tgt 2>&1 | Out-String
        $tgt = ($klist -match 'Cached TGT') -and ($klist -notmatch 'Error')
        try { $site = [System.DirectoryServices.ActiveDirectory.ActiveDirectorySite]::GetComputerSite().Name } catch { }
        try { $spns = @(& setspn.exe -L $env:COMPUTERNAME 2>$null | Select-Object -Skip 1 | ForEach-Object { $_.Trim() } | Where-Object { $_ }) } catch { }
        if ($dc) {
            $chart = & w32tm.exe /stripchart /computer:$dc /samples:1 /dataonly 2>$null | Select-Object -Last 1
            if ($chart -match ',\s*([+-]?\d+(\.\d+)?)s') { $skew = [math]::Round([double]$Matches[1], 2) }
        }
    }
    $source = (& w32tm.exe /query /source 2>$null | Out-String).Trim()
    [ordered]@{
        domain_joined     = [bool]$cs.PartOfDomain
        domain            = if ($cs.PartOfDomain) { $cs.Domain } else { $null }
        ad_site           = $site
        domain_controller = $dc
        secure_channel_ok = $secure
        kerberos_tgt_ok   = $tgt
        time_source       = $source
        time_skew_seconds = $skew
        spns              = $spns
    }
} ([ordered]@{ domain_joined = [bool]$cs.PartOfDomain })

# --- Applications, services, tasks, accounts ---------------------------------------------------------
$applications = Invoke-Section 'applications' {
    $paths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    @(Get-ItemProperty $paths -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -and -not ($_.PSObject.Properties['SystemComponent'] -and $_.SystemComponent -eq 1) } |
        Sort-Object DisplayName -Unique |
        ForEach-Object { [ordered]@{ name = $_.DisplayName; version = $(if ($_.PSObject.Properties['DisplayVersion']) { $_.DisplayVersion }); publisher = $(if ($_.PSObject.Properties['Publisher']) { $_.Publisher }) } })
} @()

$services = Invoke-Section 'services' {
    @(Get-CimInstance Win32_Service | Sort-Object Name | ForEach-Object {
        [ordered]@{
            name         = $_.Name
            display_name = $_.DisplayName
            status       = if ($_.State -eq 'Running') { 'Running' } else { 'Stopped' }
            start_mode   = $_.StartMode
            account      = $_.StartName
        }
    })
} @()

$tasks = Invoke-Section 'scheduled_tasks' {
    @(Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
        $info = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
        [ordered]@{
            name        = $_.TaskName
            path        = $_.TaskPath
            state       = [string]$_.State
            run_as      = $_.Principal.UserId
            last_result = if ($info) { [int]$info.LastTaskResult } else { $null }
            enabled     = ($_.State -ne 'Disabled')
        }
    })
} @()

$accounts = @{}
foreach ($s in $services) {
    $type = Get-AccountType $s.account
    if ($type -ne 'builtin') {
        if (-not $accounts.ContainsKey($s.account)) { $accounts[$s.account] = [ordered]@{ account = $s.account; type = $type; used_by = New-Object System.Collections.Generic.List[string] } }
        $accounts[$s.account].used_by.Add($s.name)
    }
}
foreach ($t in $tasks) {
    $type = Get-AccountType $t.run_as
    if ($t.run_as -and $type -ne 'builtin') {
        if (-not $accounts.ContainsKey($t.run_as)) { $accounts[$t.run_as] = [ordered]@{ account = $t.run_as; type = $type; used_by = New-Object System.Collections.Generic.List[string] } }
        $accounts[$t.run_as].used_by.Add($t.name)
    }
}
$serviceAccounts = @($accounts.Values | ForEach-Object { [ordered]@{ account = $_.account; type = $_.type; used_by = @($_.used_by) } })

$features = Invoke-Section 'roles_features' {
    if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) { @(Get-WindowsFeature | Where-Object Installed | ForEach-Object { $_.Name }) } else { @() }
} @()

$certificates = Invoke-Section 'certificates' {
    @(Get-ChildItem Cert:\LocalMachine\My | ForEach-Object {
        [ordered]@{ subject = $_.Subject; thumbprint = $_.Thumbprint; not_after = ConvertTo-IsoDate $_.NotAfter; store = 'LocalMachine\My'; has_private_key = $_.HasPrivateKey }
    })
} @()

$shares = Invoke-Section 'shares' {
    @(Get-CimInstance Win32_Share | Where-Object { $_.Type -eq 0 -or $_.Name -like '*$' } | ForEach-Object { [ordered]@{ name = $_.Name; path = $_.Path } })
} @()

# --- Performance ------------------------------------------------------------------------------------
$performance = Invoke-Section 'performance' {
    $interval = [math]::Max(1, [math]::Floor($PerfSampleSeconds / 12))
    $samples = Get-Counter -Counter '\Processor(_Total)\% Processor Time', '\Memory\% Committed Bytes In Use', '\PhysicalDisk(_Total)\Avg. Disk sec/Transfer', '\Network Interface(*)\Bytes Total/sec' -SampleInterval $interval -MaxSamples 12
    $values = @{}
    foreach ($s in $samples.CounterSamples) {
        $key = ($s.Path -split '\\')[-1]
        if (-not $values.ContainsKey($key)) { $values[$key] = New-Object System.Collections.Generic.List[double] }
        $values[$key].Add($s.CookedValue)
    }
    $cpu = @($values['% processor time'] | Sort-Object)
    $p95 = if ($cpu.Count) { $cpu[[math]::Min($cpu.Count - 1, [math]::Floor($cpu.Count * 0.95))] } else { $null }
    [ordered]@{
        sample_window_minutes = [math]::Round($PerfSampleSeconds / 60, 1)
        cpu_avg_pct           = [math]::Round(($cpu | Measure-Object -Average).Average, 1)
        cpu_p95_pct           = [math]::Round($p95, 1)
        memory_avg_pct        = [math]::Round((@($values['% committed bytes in use']) | Measure-Object -Average).Average, 1)
        disk_latency_ms       = [math]::Round((@($values['avg. disk sec/transfer']) | Measure-Object -Average).Average * 1000, 2)
        network_mbps          = [math]::Round((@($values['bytes total/sec']) | Measure-Object -Sum).Sum / 12 * 8 / 1MB, 2)
    }
} ([ordered]@{})

# --- Event logs: errors/criticals grouped by source+id ---------------------------------------------------
$events = Invoke-Section 'event_logs' {
    $since = (Get-Date).AddDays(-$EventLogDays)
    $raw = foreach ($log in 'System', 'Application') {
        Get-WinEvent -FilterHashtable @{ LogName = $log; Level = 1, 2, 3; StartTime = $since } -MaxEvents 5000 -ErrorAction SilentlyContinue
    }
    @($raw | Group-Object ProviderName, Id | Sort-Object Count -Descending | Select-Object -First 150 | ForEach-Object {
        $latest = $_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
        $msg = if ($latest.Message) { ($latest.Message -replace '\s+', ' ').Trim() } else { '' }
        if ($msg.Length -gt 1000) { $msg = $msg.Substring(0, 1000) }
        [ordered]@{
            log          = $latest.LogName
            event_id     = [int]$latest.Id
            level        = $latest.LevelDisplayName
            source       = $latest.ProviderName
            time_created = ConvertTo-IsoDate $latest.TimeCreated
            message      = $msg
            count        = $_.Count
        }
    })
} @()

# --- Assemble & write -----------------------------------------------------------------------------------------
$baseline = [ordered]@{
    schema_version     = '1.0'
    collector_version  = $CollectorVersion
    collected_at       = $now.ToString('o')
    role               = $Role
    server             = $server
    os                 = $osInfo
    hardware           = $hardware
    network            = [ordered]@{
        adapters                = $adapters
        listening_ports         = $listening
        established_connections = $connections
        connectivity_tests      = $probes
        hosts_file_entries      = $hostsEntries
        firewall_profiles       = $firewall
    }
    dns                = $dnsInfo
    identity           = $identity
    applications       = $applications
    services           = $services
    scheduled_tasks    = $tasks
    service_accounts   = $serviceAccounts
    roles_features     = $features
    certificates       = $certificates
    shares             = $shares
    performance        = $performance
    event_logs         = $events
    collector_warnings = @($script:Warnings)
}

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$stamp = $now.ToString('yyyyMMddTHHmmssZ')
$file = Join-Path $OutputPath ("{0}-{1}-{2}.json" -f $env:COMPUTERNAME.ToLowerInvariant(), $Role, $stamp)
$json = $baseline | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText($file, $json, (New-Object Text.UTF8Encoding($false)))
Write-Log "baseline written to $file"

if ($UploadToS3) {
    Import-Module AWS.Tools.S3 -ErrorAction Stop
    if (-not $Bucket) {
        Import-Module AWS.Tools.SimpleSystemsManagement -ErrorAction Stop
        $Bucket = (Get-SSMParameter -Name '/migration-assurance/snapshot-bucket').Value
    }
    $key = "incoming/$($env:COMPUTERNAME.ToLowerInvariant())/$Role/$stamp.json"
    Write-S3Object -BucketName $Bucket -Key $key -File $file -ServerSideEncryption 'aws:kms' -Metadata @{ 'server-id' = $env:COMPUTERNAME.ToLowerInvariant() } | Out-Null
    Write-Log "uploaded to s3://$Bucket/$key"
}

[pscustomobject]@{ File = $file; Role = $Role; Warnings = $script:Warnings.Count }
