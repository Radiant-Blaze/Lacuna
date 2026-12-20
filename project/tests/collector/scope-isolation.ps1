[CmdletBinding()]
param(
    [switch]$Child,
    [string]$CollectorPath,
    [string]$OutputDir,
    [string]$CallTrace
)

$ErrorActionPreference = "Stop"
$nativeModulePaths = @(
    (Join-Path $PSHOME "Modules"),
    (Join-Path $env:ProgramFiles "WindowsPowerShell\Modules")
)
$env:PSModulePath = $nativeModulePaths -join [System.IO.Path]::PathSeparator

if ($Child) {
    Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop
    $global:CallTrace = $CallTrace
    [System.IO.File]::WriteAllText($CallTrace, "scope-mock-active`n")
    function global:Add-MockCall([string]$Name) {
        [System.IO.File]::AppendAllText(
            $global:CallTrace,
            $Name + [Environment]::NewLine,
            (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList @($false))
        )
    }

    function global:Get-WinEvent {
        [CmdletBinding()]
        param(
            [hashtable]$FilterHashtable,
            [string]$ListLog,
            [string]$LogName,
            [long]$MaxEvents,
            [switch]$Oldest
        )
        if ($FilterHashtable) {
            Add-MockCall ("Get-WinEvent -FilterHashtable:" + $FilterHashtable.LogName)
            $event = [pscustomobject]@{
                TimeCreated = [datetimeoffset]::Parse("2026-11-29T10:15:00Z")
            }
            $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value {
                return "<Event><System><EventID>200</EventID></System></Event>"
            }
            return $event
        }
        Add-MockCall ("Get-WinEvent -ListLog:" + $ListLog)
        return [pscustomobject]@{
            IsEnabled = $true
            RecordCount = 1
            LogMode = "Circular"
            MaximumSizeInBytes = 1048576
            LastWriteTime = [datetime]::SpecifyKind(
                [datetime]::Parse("2026-11-29T10:15:00"),
                [DateTimeKind]::Utc
            )
            LogFilePath = "synthetic.evtx"
        }
    }
    function global:auditpol.exe { Add-MockCall "auditpol.exe"; throw "unexpected audit policy call" }
    function global:Get-CimInstance { Add-MockCall "Get-CimInstance"; throw "unexpected OS metadata call" }
    function global:Get-Service { Add-MockCall "Get-Service"; throw "unexpected service metadata call" }
    function global:Get-MpComputerStatus { Add-MockCall "Get-MpComputerStatus"; throw "unexpected Defender call" }
    function global:Get-ItemProperty { Add-MockCall "Get-ItemProperty"; throw "unexpected registry call" }
    function global:Get-ChildItem { Add-MockCall "Get-ChildItem"; throw "unexpected Prefetch call" }

    foreach ($name in @(
        "Get-WinEvent",
        "auditpol.exe",
        "Get-CimInstance",
        "Get-Service",
        "Get-MpComputerStatus",
        "Get-ItemProperty",
        "Get-ChildItem"
    )) {
        $command = Get-Command $name -ErrorAction Stop
        if ($command.CommandType.ToString() -ne "Function") {
            throw "Safety mock was not active for $name; collector invocation aborted."
        }
    }

    try {
        & $CollectorPath `
            -OutputDir $OutputDir `
            -StartTime "2026-11-29T10:00:00Z" `
            -EndTime "2026-11-29T11:00:00Z" `
            -Sources "event-logs" `
            -Channels "Microsoft-Windows-TaskScheduler/Operational" `
            -MaxEventsPerChannel 20
    } catch {
        Write-Output $_.ScriptStackTrace
        $_ | Format-List * -Force | Out-String | Write-Output
        exit 1
    }
    exit $LASTEXITCODE
}

if (-not $CollectorPath -or -not $OutputDir -or -not $CallTrace) {
    throw "CollectorPath, OutputDir, and CallTrace are required."
}
if (Test-Path -LiteralPath $OutputDir) {
    throw "Test output directory must be fresh."
}
if (Test-Path -LiteralPath $CallTrace) {
    throw "Test call trace must not already exist."
}

$powershell = Get-Command powershell.exe -ErrorAction Stop
& $powershell.Source -NoProfile -NonInteractive -ExecutionPolicy Bypass `
    -File $PSCommandPath `
    -Child `
    -CollectorPath $CollectorPath `
    -OutputDir $OutputDir `
    -CallTrace $CallTrace
$childExit = $LASTEXITCODE
if ($childExit -ne 0) { throw "Mocked collector failed with exit code $childExit." }

$calls = @(Get-Content -LiteralPath $CallTrace)
$expectedCalls = @(
    "scope-mock-active",
    "Get-WinEvent -ListLog:Microsoft-Windows-TaskScheduler/Operational",
    "Get-WinEvent -FilterHashtable:Microsoft-Windows-TaskScheduler/Operational"
)
if ($calls.Count -ne $expectedCalls.Count) {
    throw "Unexpected collector call count: $($calls -join ', ')."
}
for ($index = 0; $index -lt $expectedCalls.Count; $index++) {
    if ($calls[$index] -ne $expectedCalls[$index]) {
        throw "Unexpected collector call at index $index`: $($calls[$index])."
    }
}

$manifestPath = Join-Path $OutputDir "manifest.json"
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if (@($manifest.host.PSObject.Properties).Count -ne 0) {
    throw "Task Scheduler-only bundle contains host metadata."
}
if ($manifest.sources.Count -ne 1 -or $manifest.sources[0].id -ne "evtx-task-scheduler") {
    throw "Task Scheduler-only manifest contains unexpected sources."
}
if ($manifest.collection.complete) {
    throw "A restricted source selection was incorrectly marked complete."
}
if ($manifest.collection.commands.Count -ne 2) {
    throw "Manifest command list does not reflect actual selected operations."
}
if ($manifest.collection.selection.selected_source_families.Count -ne 1 -or
    $manifest.collection.selection.selected_source_families[0] -ne "event-logs") {
    throw "Manifest selection does not record event-logs only."
}
if ($manifest.collection.selection.selected_event_channels.Count -ne 1 -or
    $manifest.collection.selection.selected_event_channels[0] -ne "Microsoft-Windows-TaskScheduler/Operational") {
    throw "Manifest selection does not record the exact Task Scheduler channel."
}

$sourcePath = Join-Path $OutputDir $manifest.sources[0].path
$hash = Get-FileHash -LiteralPath $sourcePath -Algorithm SHA256
if ($hash.Hash.ToLowerInvariant() -ne $manifest.sources[0].sha256) {
    throw "Manifest source hash does not match the collected file."
}

$actualFiles = @([System.IO.Directory]::EnumerateFiles($OutputDir, "*", [System.IO.SearchOption]::AllDirectories))
if ($actualFiles.Count -ne 2) { throw "Task Scheduler-only output inventory is incorrect." }
Write-Output "Mocked Task Scheduler-only scope and manifest checks passed."
