# Offline-only V06 preflight. It never invokes the production event query.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputDir
)

$ErrorActionPreference = "Stop"
$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\..\.."))
$collector = Join-Path $root "collector\LacunaCollect.ps1"
$helperTests = Join-Path $PSScriptRoot "event-limit.ps1"
$resolvedOutput = [System.IO.Path]::GetFullPath($OutputDir)
$taskScheduler = "Microsoft-Windows-TaskScheduler/Operational"

if (Test-Path -LiteralPath $resolvedOutput) {
    throw "OutputDir must not exist; offline preflight must not write into an existing path."
}

$tokens = $null
$parseErrors = $null
[System.Management.Automation.Language.Parser]::ParseFile(
    $collector,
    [ref]$tokens,
    [ref]$parseErrors
) | Out-Null
if ($parseErrors.Count -gt 0) {
    $details = ($parseErrors | ForEach-Object { $_.Message }) -join "; "
    throw "Collector script did not parse: $details"
}

$collectorText = [System.IO.File]::ReadAllText($collector)
foreach ($required in @(
    $taskScheduler,
    '"Microsoft-Windows-TaskScheduler/Operational" = "evtx-task-scheduler"',
    '$probeLimit = [int64]$Limit + 1',
    'collection_truncated = $eventExport.collection_truncated',
    'Get-FileHash -LiteralPath $fullPath -Algorithm SHA256'
)) {
    if (-not $collectorText.Contains($required)) {
        throw "Collector contract check failed: $required"
    }
}

$powershell = Get-Command powershell.exe -ErrorAction Stop
$dryRunOutput = @(
    & $powershell.Source -NoProfile -NonInteractive -ExecutionPolicy Bypass `
        -File $collector `
        -OutputDir $resolvedOutput `
        -StartTime "2026-11-23T00:00:00Z" `
        -EndTime "2026-11-30T00:00:00Z" `
        -Channels $taskScheduler `
        -MaxEventsPerChannel 20 `
        -DryRun 2>&1
)
$dryRunExit = $LASTEXITCODE
if ($dryRunExit -ne 0) {
    throw "Collector dry-run failed with exit code $dryRunExit`: $($dryRunOutput -join ' ')"
}
$dryRunText = $dryRunOutput -join "`n"
if (-not $dryRunText.Contains($taskScheduler) -or -not $dryRunText.Contains("No files were written.")) {
    throw "Collector dry-run did not confirm the requested channel and no-write behavior."
}
if (Test-Path -LiteralPath $resolvedOutput) {
    throw "Collector dry-run unexpectedly created OutputDir."
}

$helperOutput = @(
    & $powershell.Source -NoProfile -NonInteractive -ExecutionPolicy Bypass `
        -File $helperTests 2>&1
)
$helperExit = $LASTEXITCODE
if (
    $helperExit -ne 0 -or
    -not (($helperOutput -join "`n").Contains("PowerShell event-limit and time-window contract tests passed."))
) {
    throw "Offline collector helper checks failed: $($helperOutput -join ' ')"
}
if (Test-Path -LiteralPath $resolvedOutput) {
    throw "Offline helper checks unexpectedly created OutputDir."
}

Write-Output "V06 offline smoke preflight passed."
Write-Output "Task Scheduler selection, configured event cap, hash path, and truncation metadata were checked."
Write-Output "Dry-run and mocked failure/limit helpers passed; no event logs were queried."
