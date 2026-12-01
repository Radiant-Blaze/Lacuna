# Exercise collector helper contracts without reading host logs.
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
$definition = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq "Get-LacunaChannelEvents"
}, $true)
if ($null -eq $definition) { throw "Production event-query helper was not found." }
. ([scriptblock]::Create($definition.Extent.Text))
$failureDefinition = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq "Get-LacunaFailureReason"
}, $true)
if ($null -eq $failureDefinition) { throw "Production failure-classification helper was not found." }
. ([scriptblock]::Create($failureDefinition.Extent.Text))
$auditDefinition = $ast.Find({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -eq "Invoke-LacunaAuditPolicy"
}, $true)
if ($null -eq $auditDefinition) { throw "Production audit-policy helper was not found." }
. ([scriptblock]::Create($auditDefinition.Extent.Text))



$script:MockRecords = @()
$script:MockRequestedMax = 0
$script:MockNoMatch = $false
$script:MockFailure = $false
$script:MockProbeFailure = $false

function Get-WinEvent {
    [CmdletBinding()]
    param(

        [hashtable]$FilterHashtable,
        [string]$LogName,
        [long]$MaxEvents,
        [switch]$Oldest
    )
    $script:MockRequestedMax = $MaxEvents
    if ($script:MockFailure) { throw [System.UnauthorizedAccessException]::new("synthetic access failure") }
    if ($script:MockNoMatch -and $FilterHashtable) {
        $exception = [System.InvalidOperationException]::new("synthetic no-match")
        $record = [System.Management.Automation.ErrorRecord]::new(
            $exception,
            "NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand",
            [System.Management.Automation.ErrorCategory]::ObjectNotFound,
            $null
        )
        throw $record
    }
    if ($script:MockProbeFailure -and -not $FilterHashtable) {
        throw [System.UnauthorizedAccessException]::new("synthetic probe access failure")
    }
    if ($FilterHashtable) {
        for ($index = 0; $index -lt $script:MockRecords.Count -and $index -lt $MaxEvents; $index++) {
            $script:MockRecords[$index]
        }
    } elseif ($LogName -and $script:MockRecords.Count -gt 0) {
        $script:MockRecords[0]
    }
}

function Assert-Equal([object]$Actual, [object]$Expected, [string]$Name) {
    if ($Actual -ne $Expected) { throw "$Name expected '$Expected' but got '$Actual'." }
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
Assert-Equal $reason "channel_not_found" "missing-channel classification"

$unknownError = [System.Management.Automation.ErrorRecord]::new(
    [System.Exception]::new("synthetic collection failure"),
    "UnknownCollectionFailure",
    [System.Management.Automation.ErrorCategory]::NotSpecified,
    $null
)
$reason = Get-LacunaFailureReason -ErrorRecord $unknownError -DefaultReason "collection_error"
Assert-Equal $reason "collection_error" "unknown failure classification"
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


$script:MockRecords = @(
    [pscustomobject]@{ id = 1 },
    [pscustomobject]@{ id = 2 },
    [pscustomobject]@{ id = 3 }
)
$exact = Get-LacunaChannelEvents -ChannelName "Security" `
    -StartUtc ([datetimeoffset]::UtcNow.AddDays(-1)) `
    -EndUtc ([datetimeoffset]::UtcNow) -Limit 3 -ExpectedRecordCount 3
Assert-Equal $script:MockRequestedMax 4 "exact-bound lookahead"
Assert-Equal $exact.record_count 3 "exact-bound count"
Assert-Equal $exact.collection_truncated $false "exact-bound marker"

$script:MockRecords = @(
    [pscustomobject]@{ id = 1 },
    [pscustomobject]@{ id = 2 },
    [pscustomobject]@{ id = 3 }
)
$capped = Get-LacunaChannelEvents -ChannelName "System" `
    -StartUtc ([datetimeoffset]::UtcNow.AddDays(-1)) `
    -EndUtc ([datetimeoffset]::UtcNow) -Limit 2 -ExpectedRecordCount 3
Assert-Equal $capped.record_count 2 "capped count"
Assert-Equal $capped.collection_truncated $true "capped marker"
Assert-Equal $capped.events[0].id 1 "first retained event"
Assert-Equal $capped.events[1].id 2 "last retained event"
Assert-Equal $script:MockRequestedMax 3 "cap lookahead"

$script:MockRecords = @()
$script:MockNoMatch = $true
$empty = Get-LacunaChannelEvents -ChannelName "Application" `
    -StartUtc ([datetimeoffset]::UtcNow.AddDays(-1)) `
    -EndUtc ([datetimeoffset]::UtcNow) -Limit 2 -ExpectedRecordCount 0
Assert-Equal $empty.record_count 0 "empty count"
Assert-Equal $empty.collection_truncated $false "empty marker"
$script:MockNoMatch = $false

$script:MockRecords = @(
    [pscustomobject]@{ id = 1 },
    [pscustomobject]@{ id = 2 },
    [pscustomobject]@{ id = 3 }
)
$smallLimit = Get-LacunaChannelEvents -ChannelName "Security" `
    -StartUtc ([datetimeoffset]::UtcNow.AddDays(-1)) `
    -EndUtc ([datetimeoffset]::UtcNow) -Limit 1 -ExpectedRecordCount 3
$largerLimit = Get-LacunaChannelEvents -ChannelName "System" `
    -StartUtc ([datetimeoffset]::UtcNow.AddDays(-1)) `
    -EndUtc ([datetimeoffset]::UtcNow) -Limit 2 -ExpectedRecordCount 3
Assert-Equal $smallLimit.record_count 1 "independent small source count"
Assert-Equal $smallLimit.collection_truncated $true "independent small source limit"
Assert-Equal $largerLimit.record_count 2 "independent large source count"
Assert-Equal $largerLimit.collection_truncated $true "independent large source limit"
Assert-Equal $script:MockRequestedMax 3 "independent large source lookahead"

$script:MockNoMatch = $true
$script:MockProbeFailure = $true
$probeFailure = $false
try {
    $null = Get-LacunaChannelEvents -ChannelName "Application" `
        -StartUtc ([datetimeoffset]::UtcNow.AddDays(-1)) `
        -EndUtc ([datetimeoffset]::UtcNow) -Limit 2 -ExpectedRecordCount 0
} catch {
    $probeFailure = $_.Exception -is [System.UnauthorizedAccessException]
}
Assert-Equal $probeFailure $true "no-match access failure probe"
$script:MockProbeFailure = $false
$script:MockNoMatch = $false

$script:MockFailure = $true
$failed = $false
try {
    Get-LacunaChannelEvents -ChannelName "Security" `
        -StartUtc ([datetimeoffset]::UtcNow.AddDays(-1)) `
        -EndUtc ([datetimeoffset]::UtcNow) -Limit 2 -ExpectedRecordCount 10 | Out-Null
} catch {
    $failed = $_.Exception -is [System.UnauthorizedAccessException]
}
Assert-Equal $failed $true "interrupted/access failure propagation"

Write-Output "PowerShell event-limit contract tests passed."
