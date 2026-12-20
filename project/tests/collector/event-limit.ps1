# Exercise production collector helpers with synthetic records only.
$ErrorActionPreference = "Stop"
$collectorPath = [System.IO.Path]::GetFullPath(
    (Join-Path $PSScriptRoot "..\..\..\collector\LacunaCollect.ps1")
)
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    $collectorPath, [ref]$tokens, [ref]$parseErrors
)
if ($parseErrors.Count -gt 0) {
    $details = ($parseErrors | ForEach-Object { $_.Message }) -join "; "
    throw "Collector script did not parse: $details"
}
foreach ($functionName in @(
    "Get-LacunaChannelEvents",
    "Get-LacunaFailureReason",
    "Invoke-LacunaAuditPolicy"
)) {
    $definition = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq $functionName
    }, $true)
    if ($null -eq $definition) { throw "Production helper was not found: $functionName" }
    . ([scriptblock]::Create($definition.Extent.Text))
}

$script:MockRecords = @()
$script:MockRequestedMax = 0
$script:MockNoMatch = $false
$script:MockFailure = $false
$script:MockFilteredCalls = 0
$script:MockUnfilteredCalls = 0

function Get-WinEvent {
    [CmdletBinding()]
    param(
        [hashtable]$FilterHashtable,
        [string]$LogName,
        [long]$MaxEvents,
        [switch]$Oldest
    )
    if (-not $FilterHashtable) {
        $script:MockUnfilteredCalls++
        return
    }
    $script:MockFilteredCalls++
    $script:MockRequestedMax = $MaxEvents
    if ($script:MockFailure) {
        throw [System.UnauthorizedAccessException]::new("synthetic access failure")
    }
    if ($script:MockNoMatch) {
        $exception = [System.InvalidOperationException]::new("synthetic no-match")
        $record = [System.Management.Automation.ErrorRecord]::new(
            $exception,
            "NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand",
            [System.Management.Automation.ErrorCategory]::ObjectNotFound,
            $null
        )
        throw $record
    }
    for ($index = 0; $index -lt $script:MockRecords.Count -and $index -lt $MaxEvents; $index++) {
        $script:MockRecords[$index]
    }
}

function New-MockEvent([int]$Id, [string]$Time) {
    $event = [pscustomobject]@{
        id = $Id
        TimeCreated = [datetimeoffset]::Parse(
            $Time,
            [System.Globalization.CultureInfo]::InvariantCulture
        )
    }
    $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value {
        return "<Event><System><EventID>$($this.id)</EventID></System></Event>"
    }
    return $event
}

function Assert-Equal([object]$Actual, [object]$Expected, [string]$Name) {
    if ($Actual -ne $Expected) {
        throw "$Name expected '$Expected' but got '$Actual'."
    }
}

$accessError = [System.Management.Automation.ErrorRecord]::new(
    [System.UnauthorizedAccessException]::new("synthetic access denial"),
    "AccessDenied",
    [System.Management.Automation.ErrorCategory]::PermissionDenied,
    $null
)
$reason = Get-LacunaFailureReason -ErrorRecord $accessError -DefaultReason "collection_error"
Assert-Equal $reason "access_denied" "permission category classification"

$privilegeError = [System.Management.Automation.ErrorRecord]::new(
    [System.ComponentModel.Win32Exception]::new(1314),
    "PrivilegeNotHeld",
    [System.Management.Automation.ErrorCategory]::NotSpecified,
    $null
)
$reason = Get-LacunaFailureReason -ErrorRecord $privilegeError -DefaultReason "collection_error"
Assert-Equal $reason "access_denied" "native privilege classification"

$missingError = [System.Management.Automation.ErrorRecord]::new(
    [System.Exception]::new("synthetic absent channel"),
    "ObjectNotFound",
    [System.Management.Automation.ErrorCategory]::ObjectNotFound,
    $null
)
$reason = Get-LacunaFailureReason -ErrorRecord $missingError -DefaultReason "collection_error"
Assert-Equal $reason "collection_error" "generic missing-resource classification"
$reason = Get-LacunaFailureReason -ErrorRecord $missingError -DefaultReason "unavailable"
Assert-Equal $reason "unavailable" "metadata unavailable classification"

$unsupportedError = [System.Management.Automation.ErrorRecord]::new(
    [System.Management.Automation.CommandNotFoundException]::new("synthetic unsupported command"),
    "CommandNotFound",
    [System.Management.Automation.ErrorCategory]::ObjectNotFound,
    $null
)
$reason = Get-LacunaFailureReason -ErrorRecord $unsupportedError -DefaultReason "collection_error"
Assert-Equal $reason "unsupported" "unsupported command classification"

$priorPreference = $ErrorActionPreference
function auditpol.exe {
    Write-Error "synthetic native stderr for access denied"
    $global:LASTEXITCODE = 1314
}
$ErrorActionPreference = "Stop"
$auditInvocation = Invoke-LacunaAuditPolicy
Assert-Equal $auditInvocation.exit_code 1314 "native auditpol exit code"
Assert-Equal $ErrorActionPreference "Stop" "error preference restored"
Remove-Item Function:\auditpol.exe
$ErrorActionPreference = $priorPreference

$start = [datetimeoffset]::Parse("2026-11-29T10:00:00Z")
$end = [datetimeoffset]::Parse("2026-11-29T11:00:00Z")
$script:MockRecords = @(
    (New-MockEvent 1 "2026-11-29T10:10:00Z"),
    (New-MockEvent 2 "2026-11-29T10:20:00Z"),
    (New-MockEvent 3 "2026-11-29T10:30:00Z")
)
$exact = Get-LacunaChannelEvents -ChannelName "Security" `
    -StartUtc $start -EndUtc $end -Limit 3
Assert-Equal $script:MockRequestedMax 4 "exact-bound lookahead"
Assert-Equal $exact.record_count 3 "exact-bound count"
Assert-Equal $exact.collection_truncated $false "exact-bound marker"

$capped = Get-LacunaChannelEvents -ChannelName "System" `
    -StartUtc $start -EndUtc $end -Limit 2
Assert-Equal $capped.record_count 2 "capped count"
Assert-Equal $capped.collection_truncated $true "capped marker"
Assert-Equal $capped.events[0].id 1 "first retained event"
Assert-Equal $capped.events[1].id 2 "last retained event"
Assert-Equal $script:MockRequestedMax 3 "cap lookahead"

$script:MockRecords = @((New-MockEvent 4 "2026-11-29T09:59:59Z"))
$olderOnly = Get-LacunaChannelEvents -ChannelName "Application" `
    -StartUtc $start -EndUtc $end -Limit 2
Assert-Equal $olderOnly.record_count 0 "older-only result count"

$script:MockRecords = @((New-MockEvent 5 "2026-11-29T11:00:01Z"))
$newerOnly = Get-LacunaChannelEvents -ChannelName "Application" `
    -StartUtc $start -EndUtc $end -Limit 2
Assert-Equal $newerOnly.record_count 0 "newer-only result count"

$script:MockRecords = @(
    (New-MockEvent 6 "2026-11-29T10:00:00Z"),
    (New-MockEvent 7 "2026-11-29T11:00:00Z")
)
$boundaries = Get-LacunaChannelEvents -ChannelName "Application" `
    -StartUtc $start -EndUtc $end -Limit 2
Assert-Equal $boundaries.record_count 2 "inclusive boundary count"

$script:MockRecords = @(
    (New-MockEvent 8 "2026-11-29T09:59:59Z"),
    (New-MockEvent 9 "2026-11-29T05:30:00-05:00"),
    (New-MockEvent 10 "2026-11-29T11:00:01Z")
)
$timezone = Get-LacunaChannelEvents -ChannelName "Application" `
    -StartUtc $start -EndUtc $end -Limit 2
Assert-Equal $timezone.record_count 1 "timezone-normalized in-window count"
Assert-Equal $timezone.events[0].id 9 "timezone-normalized event"

$script:MockRecords = @()
$script:MockNoMatch = $true
$empty = Get-LacunaChannelEvents -ChannelName "Application" `
    -StartUtc $start -EndUtc $end -Limit 2
Assert-Equal $empty.record_count 0 "empty-window result count"
Assert-Equal $empty.collection_truncated $false "empty-window marker"
Assert-Equal $script:MockUnfilteredCalls 0 "no unfiltered time-window probe"
$script:MockNoMatch = $false

$script:MockFailure = $true
$failed = $false
try {
    Get-LacunaChannelEvents -ChannelName "Security" `
        -StartUtc $start -EndUtc $end -Limit 2 | Out-Null
} catch {
    $failed = $_.Exception -is [System.UnauthorizedAccessException]
}
Assert-Equal $failed $true "interrupted/access failure propagation"

Write-Output "PowerShell event-limit and time-window contract tests passed."
