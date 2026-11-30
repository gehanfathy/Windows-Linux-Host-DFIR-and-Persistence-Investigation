<#
.SYNOPSIS
    Read-only Windows evidence collector for the DFIR & Persistence
    Investigation project.

.DESCRIPTION
    Collects the following evidence from the LOCAL machine only, and writes
    JSON output files into -OutputDir (default: .\output\windows):

    --- Event logs ---------------------------------------------------------
      1. Security events 4624 / 4625 / 4720 / 4732 / 1102  -> security_events.jsonl
    --- Configuration artifacts --------------------------------------------
      2. Scheduled tasks (name, author, action, run-as)    -> scheduled_tasks.json
      3. Services (name, status, start type, binary path)  -> services.json
      4. Registry Run keys (HKLM + HKCU, read only)        -> registry_runkeys.json
      5. Startup folder entries (all users + AllUsers)     -> startup_folder.json
    --- Host-state artifacts ------------------------------------------------
      6. Running processes (pid, ppid, path, cmdline)      -> processes.json
      7. WMI event subscriptions (filter/consumer binding) -> wmi_subscriptions.json
      8. Prefetch traces (file names + timestamps)         -> prefetch.json
      9. Local users + Administrators group members        -> local_users.json
    --- Audit ---------------------------------------------------------------
     10. A collection summary / audit of what was gathered -> collection_summary.json

    SAFETY RULES (per team guide 03):
      - READ-ONLY: uses Get-* cmdlets only. Never clears logs, never edits
        the registry, never stops services, never creates tasks.
      - No passwords, tokens or private keys are collected.
      - If a source is unavailable (no permission / missing), it is logged
        in collection_summary.json instead of fabricating data.

.PARAMETER OutputDir
    Folder where the JSON output files are written.

.PARAMETER MaxEvents
    Maximum number of security events to collect (default 500).

.EXAMPLE
    # PowerShell "Run as Administrator" is recommended (Security log access)
    Set-ExecutionPolicy -Scope Process Bypass
    .\collectors\windows\collector.ps1 -OutputDir .\output\windows -MaxEvents 500
#>

[CmdletBinding()]
param(
    [string]$OutputDir = ".\output\windows",
    [int]$MaxEvents = 500
)

$ErrorActionPreference = "Continue"

$ComputerName = $env:COMPUTERNAME
$CollectedAt = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$summary = [ordered]@{
    host_id      = $ComputerName
    collected_at = $CollectedAt
    mode         = "read-only"
    sources      = @()
}

function Get-UtcIso {
    param($DateTime)
    $DateTime.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
}

# ============================================================
# 1) Security Event Log (4624 / 4625 / 4720 / 4732 / 1102)
# ============================================================
$sourceName = "Security Event Log (4624/4625/4720/4732/1102)"
try {
    $filter = @{ LogName = "Security"; Id = 4624, 4625, 4720, 4732, 1102 }
    $events = Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop

    $path = Join-Path $OutputDir "security_events.jsonl"
    $count = 0

    foreach ($e in $events) {
        $xml = [xml]$e.ToXml()
        $data = @{}
        if ($xml.Event.EventData -and $xml.Event.EventData.Data) {
            foreach ($d in $xml.Event.EventData.Data) {
                if ($d.Name) { $data[$d.Name] = $d."#text" }
            }
        }

        $targetUsername = $data["TargetUserName"]
        $groupName = ""

        if ($e.Id -eq 4732) {
            # 4732: MemberName = account added, TargetUserName = group name
            $targetUsername = $data["MemberName"]
            $groupName = $data["TargetUserName"]
        }

        $record = [ordered]@{
            collection_type = "windows_security_event"
            host_id         = $ComputerName
            event_id        = $e.Id
            record_id       = $e.RecordId
            timestamp       = Get-UtcIso $e.TimeCreated
            provider        = $e.ProviderName
            message         = (($e.Message -split "`n")[0]).Trim()
            data            = [ordered]@{
                target_username  = $targetUsername
                subject_username = $data["SubjectUserName"]
                group_name       = $groupName
                source_ip        = $data["IpAddress"]
                logon_type       = $data["LogonType"]
                workstation_name = $data["WorkstationName"]
                status_code      = $data["Status"]
            }
        }

        $json = $record | ConvertTo-Json -Compress -Depth 5
        Add-Content -Path $path -Value $json -Encoding UTF8
        $count++
    }

    if ($count -gt 0) {
        $summary.sources += [ordered]@{
            name   = $sourceName
            status = "collected"
            count  = $count
            output = (Resolve-Path $path).Path
        }
    }
    else {
        $summary.sources += [ordered]@{
            name   = $sourceName
            status = "empty"
            error  = "No matching events found"
        }
    }
}
catch {
    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "error"
        error  = $_.Exception.Message
    }
}

# ============================================================
# 2) Scheduled Tasks (read only)
# ============================================================
$sourceName = "Scheduled Tasks"
try {
    $tasks = @()
    Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
        $t = $_
        foreach ($a in $t.Actions) {
            $tasks += [ordered]@{
                name      = $t.TaskName
                path      = $t.TaskPath
                author    = $t.Author
                status    = [string]$t.State
                run_as    = [string]$t.Principal.UserId
                task_file = ("{0}{1}" -f $t.TaskPath, $t.TaskName)
                actions   = @([ordered]@{
                    execute   = [string]$a.Execute
                    arguments = [string]$a.Arguments
                })
            }
        }
    }

    $doc = [ordered]@{
        collection_type = "windows_scheduled_tasks"
        host_id         = $ComputerName
        collected_at    = $CollectedAt
        items           = $tasks
    }
    $path = Join-Path $OutputDir "scheduled_tasks.json"
    $doc | ConvertTo-Json -Depth 5 | Set-Content -Path $path -Encoding UTF8

    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "collected"
        count  = @($tasks).Count
        output = (Resolve-Path $path).Path
    }
}
catch {
    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "error"
        error  = $_.Exception.Message
    }
}

# ============================================================
# 3) Services (read only)
# ============================================================
$sourceName = "Windows Services"
try {
    $services = Get-CimInstance -ClassName Win32_Service -ErrorAction Stop |
        ForEach-Object {
            [ordered]@{
                name         = $_.Name
                display_name = $_.DisplayName
                status       = $_.State
                start_type   = $_.StartMode
                account      = $_.StartName
                binary_path  = $_.PathName
            }
        }

    $doc = [ordered]@{
        collection_type = "windows_services"
        host_id         = $ComputerName
        collected_at    = $CollectedAt
        items           = @($services)
    }
    $path = Join-Path $OutputDir "services.json"
    $doc | ConvertTo-Json -Depth 5 | Set-Content -Path $path -Encoding UTF8

    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "collected"
        count  = @($services).Count
        output = (Resolve-Path $path).Path
    }
}
catch {
    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "error"
        error  = $_.Exception.Message
    }
}

# ============================================================
# 4) Registry Run Keys (HKLM + HKCU, read only)
# ============================================================
$sourceName = "Registry Run Keys (HKLM/HKCU)"
try {
    $runKeys = @()
    $runKeyPaths = @(
        @{ hive = "HKLM"; key = "SOFTWARE\Microsoft\Windows\CurrentVersion\Run" },
        @{ hive = "HKCU"; key = "SOFTWARE\Microsoft\Windows\CurrentVersion\Run" }
    )

    foreach ($p in $runKeyPaths) {
        $full = "{0}:\{1}" -f $p.hive, $p.key
        if (Test-Path $full) {
            $props = Get-ItemProperty -Path $full -ErrorAction Stop
            foreach ($prop in $props.PSObject.Properties) {
                if ($prop.Name -like "PS*") { continue }
                $runKeys += [ordered]@{
                    hive       = $p.hive
                    key        = $p.key
                    value_name = $prop.Name
                    command    = [string]$prop.Value
                }
            }
        }
    }

    $doc = [ordered]@{
        collection_type = "windows_registry_runkeys"
        host_id         = $ComputerName
        collected_at    = $CollectedAt
        items           = @($runKeys)
    }
    $path = Join-Path $OutputDir "registry_runkeys.json"
    $doc | ConvertTo-Json -Depth 5 | Set-Content -Path $path -Encoding UTF8

    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "collected"
        count  = @($runKeys).Count
        output = (Resolve-Path $path).Path
    }
}
catch {
    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "error"
        error  = $_.Exception.Message
    }
}

# ============================================================
# 5) Startup Folders (all users + AllUsers, read only)
# ============================================================
$sourceName = "Startup Folders"
try {
    $startupItems = @()
    $folders = @(
        @{ user = "AllUsers"; folder = "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup" }
    )
    Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $folders += @{
            user   = $_.Name
            folder = Join-Path $_.FullName "AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
        }
    }

    foreach ($entry in $folders) {
        if (Test-Path $entry.folder) {
            Get-ChildItem $entry.folder -File -ErrorAction SilentlyContinue | ForEach-Object {
                $startupItems += [ordered]@{
                    user       = $entry.user
                    folder     = $entry.folder
                    name       = $_.Name
                    full_path  = $_.FullName
                    last_write = Get-UtcIso $_.LastWriteTime
                }
            }
        }
    }

    $doc = [ordered]@{
        collection_type = "windows_startup_folder"
        host_id         = $ComputerName
        collected_at    = $CollectedAt
        items           = @($startupItems)
    }
    $path = Join-Path $OutputDir "startup_folder.json"
    $doc | ConvertTo-Json -Depth 5 | Set-Content -Path $path -Encoding UTF8

    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "collected"
        count  = @($startupItems).Count
        output = (Resolve-Path $path).Path
    }
}
catch {
    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "error"
        error  = $_.Exception.Message
    }
}

# ============================================================
# 6) Running Processes (read only)
# ============================================================
$sourceName = "Running Processes"
try {
    $processes = Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
        ForEach-Object {
            [ordered]@{
                pid             = $_.ProcessId
                ppid            = $_.ParentProcessId
                name            = $_.Name
                executable_path = [string]$_.ExecutablePath
                command_line    = [string]$_.CommandLine
            }
        }

    $doc = [ordered]@{
        collection_type = "windows_processes"
        host_id         = $ComputerName
        collected_at    = $CollectedAt
        items           = @($processes)
    }
    $path = Join-Path $OutputDir "processes.json"
    $doc | ConvertTo-Json -Depth 5 | Set-Content -Path $path -Encoding UTF8

    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "collected"
        count  = @($processes).Count
        output = (Resolve-Path $path).Path
    }
}
catch {
    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "error"
        error  = $_.Exception.Message
    }
}

# ============================================================
# 7) WMI Event Subscriptions (root\subscription, read only)
# ============================================================
$sourceName = "WMI Event Subscriptions"
try {
    $filters = @{}
    Get-CimInstance -Namespace root\subscription -ClassName __EventFilter `
        -ErrorAction Stop | ForEach-Object { $filters[$_.__RELPATH] = $_ }

    $consumers = @{}
    Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer `
        -ErrorAction Stop | ForEach-Object { $consumers[$_.__RELPATH] = $_ }

    $subscriptions = @()
    Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding `
        -ErrorAction Stop | ForEach-Object {
        $filter = $null
        if ($filters.ContainsKey($_.Filter)) { $filter = $filters[$_.Filter] }
        $consumer = $null
        if ($consumers.ContainsKey($_.Consumer)) { $consumer = $consumers[$_.Consumer] }

        $consumerCommand = ""
        if ($consumer -and $consumer.CimClass.CimClassName -eq "CommandLineEventConsumer") {
            $consumerCommand = [string]$consumer.CommandLine
        }

        $subscriptions += [ordered]@{
            filter_name      = if ($filter) { $filter.Name } else { "" }
            filter_query     = if ($filter) { [string]$filter.Query } else { "" }
            consumer_name    = if ($consumer) { $consumer.Name } else { "" }
            consumer_type    = if ($consumer) { $consumer.CimClass.CimClassName } else { "" }
            consumer_command = $consumerCommand
        }
    }

    $doc = [ordered]@{
        collection_type = "windows_wmi_subscriptions"
        host_id         = $ComputerName
        collected_at    = $CollectedAt
        items           = @($subscriptions)
    }
    $path = Join-Path $OutputDir "wmi_subscriptions.json"
    $doc | ConvertTo-Json -Depth 5 | Set-Content -Path $path -Encoding UTF8

    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "collected"
        count  = @($subscriptions).Count
        output = (Resolve-Path $path).Path
    }
}
catch {
    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "error"
        error  = $_.Exception.Message
    }
}

# ============================================================
# 8) Prefetch traces (metadata only, read only)
# ============================================================
$sourceName = "Prefetch Traces"
try {
    $prefetchItems = @()
    if (Test-Path "C:\Windows\Prefetch") {
        Get-ChildItem "C:\Windows\Prefetch" -Filter "*.pf" -File `
            -ErrorAction SilentlyContinue | ForEach-Object {
            $prefetchItems += [ordered]@{
                name       = $_.Name
                full_path  = $_.FullName
                last_write = Get-UtcIso $_.LastWriteTime
            }
        }
    }

    $doc = [ordered]@{
        collection_type = "windows_prefetch"
        host_id         = $ComputerName
        collected_at    = $CollectedAt
        items           = @($prefetchItems)
    }
    $path = Join-Path $OutputDir "prefetch.json"
    $doc | ConvertTo-Json -Depth 5 | Set-Content -Path $path -Encoding UTF8

    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "collected"
        count  = @($prefetchItems).Count
        output = (Resolve-Path $path).Path
    }
}
catch {
    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "error"
        error  = $_.Exception.Message
    }
}

# ============================================================
# 9) Local Users + Administrators Group Members (read only)
# ============================================================
$sourceName = "Local Users and Administrators"
try {
    $userItems = @()
    Get-CimInstance -ClassName Win32_UserAccount -ErrorAction Stop | ForEach-Object {
        $userItems += [ordered]@{
            kind          = "user"
            name          = $_.Name
            full_name     = $_.FullName
            sid           = $_.SID
            disabled      = [bool]$_.Disabled
            local_account = [bool]$_.LocalAccount
        }
    }

    Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue |
        ForEach-Object {
        $userItems += [ordered]@{
            kind         = "admin_member"
            member       = [string]$_.Name
            group        = "Administrators"
            sid          = [string]$_.SID
            source_type  = [string]$_.ObjectClass
        }
    }

    $doc = [ordered]@{
        collection_type = "windows_local_users"
        host_id         = $ComputerName
        collected_at    = $CollectedAt
        items           = @($userItems)
    }
    $path = Join-Path $OutputDir "local_users.json"
    $doc | ConvertTo-Json -Depth 5 | Set-Content -Path $path -Encoding UTF8

    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "collected"
        count  = @($userItems).Count
        output = (Resolve-Path $path).Path
    }
}
catch {
    $summary.sources += [ordered]@{
        name   = $sourceName
        status = "error"
        error  = $_.Exception.Message
    }
}

# ============================================================
# 10) Collection summary (audit of the collection itself)
# ============================================================
$summaryPath = Join-Path $OutputDir "collection_summary.json"
$summary | ConvertTo-Json -Depth 5 | Set-Content -Path $summaryPath -Encoding UTF8

Write-Host ""
Write-Host "Collection finished (READ-ONLY - nothing was modified)." -ForegroundColor Green
foreach ($s in $summary.sources) {
    Write-Host (" - {0}: {1}" -f $s.name, $s.status)
}
Write-Host (" Output directory: {0}" -f (Resolve-Path $OutputDir).Path)
