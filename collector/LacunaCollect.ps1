#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputDir,
    [Parameter(Mandatory = $true)][string]$StartTime,
    [Parameter(Mandatory = $true)][string]$EndTime,
    [AllowEmptyString()][string]$Channels = "Security,System,Microsoft-Windows-Sysmon/Operational,Microsoft-Windows-PowerShell/Operational,PowerShellCore/Operational,Microsoft-Windows-Windows Defender/Operational,Microsoft-Windows-TaskScheduler/Operational",
    [Alias("Sources")][AllowNull()][string]$SourceSelection = $null,
    [int]$MaxEventsPerChannel = 200000,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$utf8 = New-Object System.Text.UTF8Encoding -ArgumentList $false

function Test-ControlCharacters {
    param([AllowEmptyString()][string]$Value)
    foreach ($char in $Value.ToCharArray()) {
        if ([int][char]$char -lt 32) { return $true }
    }
    return $false
}

function Get-Slug {
    param([Parameter(Mandatory = $true)][string]$Value)
    $slug = $Value.ToLowerInvariant()
    $slug = [regex]::Replace($slug, "[^a-z0-9]+", "-").Trim("-")
    if ($slug.Length -eq 0) { $slug = "channel" }
    if ($slug.Length -gt 40) { $slug = $slug.Substring(0, 40).Trim("-") }
    return $slug
}

function Get-UtcText {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    try {
        $dto = [datetimeoffset]$Value
        $text = $dto.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff", [System.Globalization.CultureInfo]::InvariantCulture)
        return ($text.TrimEnd("0").TrimEnd(".") + "Z")
    } catch {
        return $null
    }
}

function Write-Utf8Json {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][object]$Object)
    $json = $Object | ConvertTo-Json -Depth 20
    $stream = $null
    $created = $false
    try {
        $stream = [System.IO.File]::Open(
            $Path,
            [System.IO.FileMode]::CreateNew,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None
        )
        $created = $true
        $writer = New-Object -TypeName System.IO.StreamWriter -ArgumentList @($stream, $utf8)
        try {
            $writer.WriteLine($json)
        } finally {
            $writer.Dispose()
        }
    } catch {
        if ($created -and (Test-Path -LiteralPath $Path)) {
            [System.IO.File]::Delete($Path)
        }
        throw
    } finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Get-OutcomeState {
    param([Parameter(Mandatory = $true)][string]$Reason)
    switch ($Reason) {
        { $_ -in @("channel_not_found", "channel_disabled", "unavailable") } { return "unavailable" }
        "access_denied" { return "access_denied" }
        "unsupported" { return "unsupported" }
        "not_requested" { return "not_selected" }
        default { return "collection_failed" }
    }
}

function Add-Outcome {
    param(
        [Parameter(Mandatory = $true)][string]$Family,
        [Parameter(Mandatory = $true)][string]$State,
        [string]$SourceId,
        [string]$Channel,
        [string]$Reason
    )
    $entry = [ordered]@{ source_family = $Family; state = $State }
    if ($SourceId) { $entry.source_id = $SourceId }
    if ($Channel) { $entry.channel = $Channel }
    if ($Reason) { $entry.reason = $Reason }
    $script:outcomes.Add([pscustomobject]$entry) | Out-Null
}

function Write-Missing {
    param(
        [string]$SourceId,
        [string]$Kind,
        [string]$Channel,
        [string]$Reason,
        [string]$Detail,
        [string]$Family = "event-logs"
    )
    $entry = [ordered]@{ source_id = $SourceId; kind = $Kind; reason = $Reason }
    if ($Channel) { $entry.channel = $Channel }
    if ($Detail) { $entry.detail = $Detail }
    $script:missing.Add([pscustomobject]$entry) | Out-Null
    Add-Outcome -Family $Family -State (Get-OutcomeState $Reason) `
        -SourceId $SourceId -Channel $Channel -Reason $Reason
}

function Get-LacunaFailureReason {
    param(
        [Parameter(Mandatory = $true)][System.Management.Automation.ErrorRecord]$ErrorRecord,
        [Parameter(Mandatory = $true)]
        [ValidateSet("channel_not_found", "unavailable", "collection_error")]
        [string]$DefaultReason
    )
    if (
        $ErrorRecord.CategoryInfo.Category -eq
        [System.Management.Automation.ErrorCategory]::PermissionDenied
    ) {
        return "access_denied"
    }
    if (
        $ErrorRecord.FullyQualifiedErrorId -like "NoMatchingEventsFound,*" -and
        $DefaultReason -in @("channel_not_found", "unavailable")
    ) {
        if ($DefaultReason -eq "unavailable") { return "unavailable" }
        return "channel_not_found"
    }
    if (
        $ErrorRecord.CategoryInfo.Category -eq
        [System.Management.Automation.ErrorCategory]::ObjectNotFound -and
        $DefaultReason -eq "unavailable"
    ) {
        return "unavailable"
    }

    $exception = $ErrorRecord.Exception
    while ($null -ne $exception) {
        if (
            $exception -is [System.Management.Automation.CommandNotFoundException] -or
            $exception -is [System.PlatformNotSupportedException] -or
            $exception -is [System.NotSupportedException]
        ) {
            return "unsupported"
        }
        if (
            $exception -is [System.UnauthorizedAccessException] -or
            $exception -is [System.Security.SecurityException]
        ) {
            return "access_denied"
        }
        if (
            $exception -is [System.ComponentModel.Win32Exception] -and
            ($exception.NativeErrorCode -eq 5 -or $exception.NativeErrorCode -eq 1314)
        ) {
            return "access_denied"
        }
        $exception = $exception.InnerException
    }
    return $DefaultReason
}

function Stop-Collector {
    param([Parameter(Mandatory = $true)][string]$Message, [int]$ExitCode = 2)
    Write-Error -Message $Message -ErrorAction Continue
    exit $ExitCode
}

if ($null -eq $MaxEventsPerChannel -or $MaxEventsPerChannel -le 0) {
    Stop-Collector "MaxEventsPerChannel must be positive."
}
if ((Test-ControlCharacters $Channels) -or [string]::IsNullOrWhiteSpace($Channels)) {
    Stop-Collector "Channel selection must not be empty or contain control characters."
}

try {
    $started = [datetimeoffset]::Parse($StartTime, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
    $ended = [datetimeoffset]::Parse($EndTime, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
} catch {
    Stop-Collector "StartTime and EndTime must be valid timezone-aware timestamps."
}
$startUtc = $started.ToUniversalTime()
$endUtc = $ended.ToUniversalTime()
if ($startUtc -ge $endUtc) { Stop-Collector "StartTime must be before EndTime." }

$defaultChannels = @(
    "Security",
    "System",
    "Microsoft-Windows-Sysmon/Operational",
    "Microsoft-Windows-PowerShell/Operational",
    "PowerShellCore/Operational",
    "Microsoft-Windows-Windows Defender/Operational",
    "Microsoft-Windows-TaskScheduler/Operational"
)
$availableFamilies = @(
    "event-logs",
    "audit-policy",
    "channel-state",
    "host-metadata",
    "service-metadata",
    "defender-metadata",
    "registry-policy",
    "prefetch-metadata"
)
$sourceMode = "explicit"
$sourceList = New-Object System.Collections.Generic.List[string]
$seenSources = New-Object "System.Collections.Generic.HashSet[string]" ([StringComparer]::OrdinalIgnoreCase)
if ($null -eq $SourceSelection -or [string]::IsNullOrWhiteSpace($SourceSelection)) {
    $sourceMode = "legacy-default"
    foreach ($family in $availableFamilies) {
        $sourceList.Add($family)
        $seenSources.Add($family) | Out-Null
    }
} else {
    foreach ($sourceName in $SourceSelection.Split(",")) {
        $name = $sourceName.Trim()
        if (-not $name) { Stop-Collector "Source-family selection contains an empty entry." }
        if (-not ($availableFamilies -contains $name)) {
            Stop-Collector ("Unsupported source family: " + $name)
        }
        if ($seenSources.Add($name)) { $sourceList.Add($name) }
    }
    if ($sourceList.Count -eq 0) { Stop-Collector "At least one source family is required." }
}

$channelList = New-Object System.Collections.Generic.List[string]
$seenChannels = New-Object "System.Collections.Generic.HashSet[string]" ([StringComparer]::OrdinalIgnoreCase)
foreach ($channelName in $Channels.Split(",")) {
    $name = $channelName.Trim()
    if ($name.Length -eq 0) { Stop-Collector "Channel selection contains an empty entry." }
    if (Test-ControlCharacters $name) { Stop-Collector "Channel names contain control characters." }
    if ($name.Length -gt 512) { Stop-Collector "Channel name is too long." }
    if ($seenChannels.Add($name)) { $channelList.Add($name) }
}
if ($channelList.Count -eq 0) { Stop-Collector "At least one channel is required." }

try {
    $resolvedOutput = [System.IO.Path]::GetFullPath($OutputDir)
} catch {
    Stop-Collector "OutputDir is not a valid filesystem path."
}
if (Test-Path -LiteralPath $resolvedOutput) {
    try {
        $outputItem = Get-Item -LiteralPath $resolvedOutput -Force -ErrorAction Stop
    } catch {
        Stop-Collector "Output directory cannot be inspected."
    }
    if (-not $outputItem.PSIsContainer) {
        Stop-Collector "Output path exists and is not a directory."
    }
    if (($outputItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-Collector "Refusing to use an output directory that is a reparse point."
    }
    $sourcesPath = Join-Path $resolvedOutput "sources"
    if (Test-Path -LiteralPath $sourcesPath) {
        try {
            $sourcesItem = Get-Item -LiteralPath $sourcesPath -Force -ErrorAction Stop
        } catch {
            Stop-Collector "Sources directory cannot be inspected."
        }
        if (($sourcesItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-Collector "Refusing to use a sources directory that is a reparse point."
        }
    }
    try {
        $entries = [System.IO.Directory]::EnumerateFileSystemEntries($resolvedOutput).GetEnumerator()
        $hasEntries = $entries.MoveNext()
        $entries.Dispose()
    } catch {
        Stop-Collector "Output directory cannot be inspected."
    }
    if ($hasEntries) {
        Stop-Collector "Refusing to use a non-empty output directory."
    }
}

$sourceSet = New-Object "System.Collections.Generic.HashSet[string]" ([StringComparer]::OrdinalIgnoreCase)
foreach ($family in $sourceList) { $sourceSet.Add($family) | Out-Null }
$legacyMode = $sourceMode -eq "legacy-default"
$stateChannels = New-Object System.Collections.Generic.List[string]
$stateChannelSet = New-Object "System.Collections.Generic.HashSet[string]" ([StringComparer]::OrdinalIgnoreCase)
if ($sourceSet.Contains("channel-state")) {
    if ($legacyMode) {
        foreach ($channel in ($channelList.ToArray() + $defaultChannels)) {
            if ($stateChannelSet.Add($channel)) { $stateChannels.Add($channel) }
        }
    } else {
        foreach ($channel in $channelList) {
            if ($stateChannelSet.Add($channel)) { $stateChannels.Add($channel) }
        }
    }
}

if ($DryRun) {
    Write-Output "Collector plan (dry run)"
    Write-Output ("  Output: " + $resolvedOutput)
    Write-Output ("  Window: " + (Get-UtcText $startUtc) + " .. " + (Get-UtcText $endUtc))
    Write-Output ("  Selection mode: " + $sourceMode)
    Write-Output ("  Selected source families: " + ($sourceList -join ", "))
    Write-Output ("  Excluded source families: " + (($availableFamilies | Where-Object { -not $sourceSet.Contains($_) }) -join ", "))
    Write-Output ("  Selected event channels: " + ($(if ($sourceSet.Contains("event-logs")) { $channelList -join ", " } else { "(none)" })))
    Write-Output "  Required: validate selection, time window, and output path."
    Write-Output "  Selected operations:"
    if ($sourceSet.Contains("event-logs")) {
        Write-Output "    Conditional: Get-WinEvent -ListLog per selected event channel."
        Write-Output "    Conditional: Get-WinEvent -FilterHashtable export for available enabled channels."
    }
    if ($sourceSet.Contains("audit-policy")) { Write-Output "    Conditional: auditpol.exe /get /category:* /r." }
    if ($sourceSet.Contains("channel-state")) { Write-Output ("    Conditional: Get-WinEvent -ListLog for channel-state channels: " + ($stateChannels -join ", ")) }
    if ($sourceSet.Contains("host-metadata")) { Write-Output "    Conditional: Windows identity and Win32_OperatingSystem metadata." }
    if ($sourceSet.Contains("service-metadata")) { Write-Output "    Conditional: Get-Service for EventLog, Sysmon64, and WinDefend." }
    if ($sourceSet.Contains("defender-metadata")) { Write-Output "    Conditional: Get-MpComputerStatus." }
    if ($sourceSet.Contains("registry-policy")) { Write-Output "    Conditional: six PowerShell policy registry value reads." }
    if ($sourceSet.Contains("prefetch-metadata")) { Write-Output "    Conditional: Prefetch directory metadata enumeration." }
    Write-Output "  Excluded operations:"
    foreach ($family in $availableFamilies) {
        if (-not $sourceSet.Contains($family)) { Write-Output ("    " + $family) }
    }
    Write-Output "  Required on completion: create manifest.json with selected, excluded, and outcome states."
    Write-Output ("  Conditional output operations: create output directory if absent; create sources/; write only selected source files; create manifest.json.tmp and move it to manifest.json.")
    Write-Output "  No files were written."
    exit 0
}
[System.IO.Directory]::CreateDirectory($resolvedOutput) | Out-Null
$sourcesDir = Join-Path $resolvedOutput "sources"
[System.IO.Directory]::CreateDirectory($sourcesDir) | Out-Null

$missing = New-Object System.Collections.Generic.List[object]
$outcomes = New-Object System.Collections.Generic.List[object]
$executedCommands = New-Object System.Collections.Generic.List[string]
$sources = New-Object System.Collections.Generic.List[object]
$hasTruncatedEventExport = $false
$collectedUtc = [datetimeoffset]::UtcNow
$collectedText = $collectedUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)

foreach ($family in $availableFamilies) {
    if (-not $sourceSet.Contains($family)) {
        Add-Outcome -Family $family -State "not_selected" -Reason "not_requested"
    }
}

function Add-ExecutedCommand {
    param([Parameter(Mandatory = $true)][string]$Command)
    if (-not $script:executedCommands.Contains($Command)) {
        $script:executedCommands.Add($Command) | Out-Null
    }
}

function Add-Source {
    param([string]$Id, [string]$Kind, [string]$RelativePath, [string]$Origin, [string]$Channel, [string]$CollectedUtc, [object]$Metadata)
    $fullPath = Join-Path $resolvedOutput ($RelativePath -replace "/", "\")
    $hash = Get-FileHash -LiteralPath $fullPath -Algorithm SHA256
    $size = (Get-Item -LiteralPath $fullPath).Length
    $source = [ordered]@{
        id = $Id
        kind = $Kind
        path = $RelativePath
        sha256 = $hash.Hash.ToLowerInvariant()
        size = [int64]$size
        origin = $Origin
        collected_utc = $CollectedUtc
        metadata = $Metadata
    }
    if ($Channel) { $source.channel = $Channel }
    $sources.Add([pscustomobject]$source) | Out-Null
}

function Get-LacunaChannelEvents {
    param(
        [Parameter(Mandatory = $true)][string]$ChannelName,
        [Parameter(Mandatory = $true)][datetimeoffset]$StartUtc,
        [Parameter(Mandatory = $true)][datetimeoffset]$EndUtc,
        [Parameter(Mandatory = $true)][int]$Limit
    )
    $probeLimit = [int64]$Limit + 1
    try {
        $events = @(
            Get-WinEvent -FilterHashtable @{
                LogName = $ChannelName
                StartTime = $StartUtc
                EndTime = $EndUtc
            } -Oldest -MaxEvents $probeLimit -ErrorAction Stop
        )
    } catch {
        if ($_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound,*") { throw }
        $events = @()
    }
    $selected = New-Object "System.Collections.Generic.List[object]"
    foreach ($event in $events) {
        if ($null -eq $event.TimeCreated) {
            throw "An event returned without a usable TimeCreated value."
        }
        try {
            $eventTime = ([datetimeoffset]$event.TimeCreated).ToUniversalTime()
        } catch {
            throw "An event returned with an invalid TimeCreated value."
        }
        if ($eventTime -lt $StartUtc -or $eventTime -gt $EndUtc) { continue }
        if ($selected.Count -lt ($Limit + 1)) {
            $selected.Add($event) | Out-Null
        }
    }
    $truncated = $selected.Count -gt $Limit
    $writeCount = [Math]::Min($selected.Count, $Limit)
    if ($selected.Count -gt $Limit) { $selected.RemoveAt($Limit) }
    return [pscustomobject]@{
        events = $selected.ToArray()
        record_count = $writeCount
        collection_truncated = $truncated
    }
}


$canonicalChannels = [ordered]@{
    "Security" = "evtx-security"
    "System" = "evtx-system"
    "Microsoft-Windows-Sysmon/Operational" = "evtx-sysmon"
    "Microsoft-Windows-PowerShell/Operational" = "evtx-powershell"
    "PowerShellCore/Operational" = "evtx-powershell-core"
    "Microsoft-Windows-Windows Defender/Operational" = "evtx-defender"
    "Microsoft-Windows-TaskScheduler/Operational" = "evtx-task-scheduler"
}

if ($sourceSet.Contains("event-logs")) {
foreach ($channel in $channelList) {
    $sourceId = $null
    foreach ($key in $canonicalChannels.Keys) {
        if ([string]::Equals($key, $channel, [StringComparison]::OrdinalIgnoreCase)) {
            $sourceId = $canonicalChannels[$key]
            break
        }
    }
    if (-not $sourceId) { $sourceId = "evtx-" + (Get-Slug $channel) }
    $fileName = $sourceId + ".xml"
    $relativePath = "sources/" + $fileName
    $fullPath = Join-Path $sourcesDir $fileName
    Write-Output ("  " + $channel + ": collecting")

    try {
        Add-ExecutedCommand "Get-WinEvent -ListLog"
        $log = Get-WinEvent -ListLog $channel -ErrorAction Stop
        if ($null -eq $log -or @($log).Count -eq 0) {
            Write-Missing $sourceId "evtx_xml" $channel "channel_not_found" "The channel was not found."
            continue
        }
        $logEntry = $log | Select-Object -First 1
        if ($logEntry.IsEnabled -eq $false) {
            Write-Missing $sourceId "evtx_xml" $channel "channel_disabled" "The channel is disabled."
            continue
        }
    } catch {
        $reason = Get-LacunaFailureReason -ErrorRecord $_ -DefaultReason "collection_error"
        if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound,*") {
            $reason = "channel_not_found"
        }
        $detail = if ($reason -eq "access_denied") {
            "Access to the event channel was denied."
        } elseif ($reason -eq "channel_not_found") {
            "The channel was not found."
        } else {
            "The channel could not be listed."
        }
        Write-Missing $sourceId "evtx_xml" $channel $reason $detail
        continue
    }

    $eventExport = $null
    try {
        Add-ExecutedCommand "Get-WinEvent -FilterHashtable"
        $eventExport = Get-LacunaChannelEvents `
            -ChannelName $channel `
            -StartUtc $startUtc `
            -EndUtc $endUtc `
            -Limit $MaxEventsPerChannel
    } catch {
        $reason = Get-LacunaFailureReason -ErrorRecord $_ -DefaultReason "collection_error"
        $detail = if ($reason -eq "access_denied") {
            "Access to the event channel was denied."
        } else {
            "Event export failed."
        }
        Write-Missing $sourceId "evtx_xml" $channel $reason $detail
        continue
    }
    if ($eventExport.collection_truncated) { $hasTruncatedEventExport = $true }
    $stream = $null
    $writer = $null
    $fileCreated = $false
    try {
        $stream = [System.IO.File]::Open(
            $fullPath,
            [System.IO.FileMode]::CreateNew,
            [System.IO.FileAccess]::Write,
            [System.IO.FileShare]::None
        )
        $fileCreated = $true
        $settings = New-Object System.Xml.XmlWriterSettings
        $settings.Encoding = $utf8
        $settings.OmitXmlDeclaration = $false
        $settings.Indent = $false
        $writer = [System.Xml.XmlWriter]::Create($stream, $settings)
        $writer.WriteStartDocument()
        $writer.WriteStartElement("Events")
        foreach ($event in $eventExport.events) {
            $writer.WriteRaw($event.ToXml())
        }
        $writer.WriteEndElement()
        $writer.WriteEndDocument()
    } catch {
        if ($null -ne $writer) { $writer.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
        if ($fileCreated -and (Test-Path -LiteralPath $fullPath)) {
            [System.IO.File]::Delete($fullPath)
        }
        Write-Missing $sourceId "evtx_xml" $channel "collection_error" "Event export could not be written."
        continue
    } finally {
        if ($null -ne $writer -and $writer.WriteState -ne [System.Xml.WriteState]::Closed) {
            $writer.Dispose()
        }
        if ($null -ne $stream) { $stream.Dispose() }
    }
    $recordCount = $eventExport.record_count
    $channelSummary = "{0}: {1} events" -f $channel, $recordCount
    if ($eventExport.collection_truncated) {
        $channelSummary += " (partial; configured limit reached)"
    }
    Write-Output ("  " + $channelSummary)
    Add-Source $sourceId "evtx_xml" $relativePath ("Get-WinEvent -FilterHashtable {LogName=" + $channel + "}") $channel $collectedText ([ordered]@{
        record_count = $recordCount
        max_events_per_channel = $MaxEventsPerChannel
        collection_truncated = $eventExport.collection_truncated
    })
    Add-Outcome -Family "event-logs" -State "collected_successfully" `
        -SourceId $sourceId -Channel $channel
}
}

function Invoke-LacunaAuditPolicy {
    $previousErrorActionPreference = $ErrorActionPreference
    try {
        # Native stderr becomes a terminating PowerShell error under Stop in PS 5.1.
        $ErrorActionPreference = "Continue"
        $output = @(& auditpol.exe /get /category:* /r 2>&1)
        $exitCode = $LASTEXITCODE
        return [pscustomobject]@{ output = $output; exit_code = $exitCode }
    } finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
}

if ($sourceSet.Contains("audit-policy")) {
$auditPath = Join-Path $sourcesDir "auditpol.csv"
try {
    $auditCommandFailed = $false
    try {
        Add-ExecutedCommand "auditpol.exe /get /category:* /r"
        $auditInvocation = Invoke-LacunaAuditPolicy
        $auditResult = $auditInvocation.output
        $auditExitCode = $auditInvocation.exit_code
    } catch {
        $auditCommandFailed = $true
        $reason = Get-LacunaFailureReason -ErrorRecord $_ -DefaultReason "collection_error"
        $detail = if ($reason -eq "access_denied") {
            "Access to audit policy was denied."
        } else {
            "Audit policy could not be collected."
        }
        Write-Missing "auditpol" "auditpol_csv" $null $reason $detail "audit-policy"
    }
    if (-not $auditCommandFailed) {
        if ($auditExitCode -ne 0) {
            $reason = if ($auditExitCode -eq 5 -or $auditExitCode -eq 1314) {
                "access_denied"
            } elseif (@($auditResult).Count -eq 0) {
                Write-Missing "auditpol" "auditpol_csv" $null "collection_error" "Audit policy command returned no output." "audit-policy"
            } else {
                "collection_error"
            }
            $detail = if ($reason -eq "access_denied") {
                "Access to audit policy was denied."
            } else {
                "Audit policy command failed."
            }
            Write-Missing "auditpol" "auditpol_csv" $null $reason $detail "audit-policy"
        } else {
            $auditFileCreated = $false
            try {
                $auditStream = [System.IO.File]::Open(
                    $auditPath,
                    [System.IO.FileMode]::CreateNew,
                    [System.IO.FileAccess]::Write,
                    [System.IO.FileShare]::None
                )
                $auditFileCreated = $true
                $auditWriter = New-Object -TypeName System.IO.StreamWriter -ArgumentList @($auditStream, $utf8)
                $auditWriter.WriteLine(($auditResult -join "`r`n"))
                $auditWriter.Dispose()
                $auditStream.Dispose()
                Add-Source "auditpol" "auditpol_csv" "sources/auditpol.csv" "auditpol.exe /get /category:* /r" $null $collectedText ([ordered]@{})
                Add-Outcome -Family "audit-policy" -State "collected_successfully" -SourceId "auditpol"
            } catch {
                if ($auditFileCreated -and (Test-Path -LiteralPath $auditPath)) {
                    [System.IO.File]::Delete($auditPath)
                }
                Write-Missing "auditpol" "auditpol_csv" $null "collection_error" "Audit policy output could not be written." "audit-policy"
            }
        }
    }
} catch {
    Write-Missing "auditpol" "auditpol_csv" $null "collection_error" "Audit policy could not be collected." "audit-policy"
}
}

if ($sourceSet.Contains("channel-state")) {
    $channelEntries = New-Object System.Collections.Generic.List[object]
    foreach ($channel in $stateChannels) {
        $stateSourceId = "channel-state-" + (Get-Slug $channel)
        try {
            Add-ExecutedCommand "Get-WinEvent -ListLog"
            $log = Get-WinEvent -ListLog $channel -ErrorAction Stop | Select-Object -First 1
            if (-not $log) {
                Write-Missing $stateSourceId "channels_json" $channel "channel_not_found" "The channel was not found." "channel-state"
                continue
            }
            $entry = [ordered]@{
                log_name = $channel
                is_enabled = $log.IsEnabled
                log_mode = $log.LogMode
                maximum_size_bytes = $log.MaximumSizeInBytes
                record_count = $log.RecordCount
                last_write_utc = (Get-UtcText $log.LastWriteTime)
                file_path = $log.LogFilePath
            }
            $channelEntries.Add([pscustomobject]$entry) | Out-Null
            Add-Outcome -Family "channel-state" -State "collected_successfully" `
                -SourceId $stateSourceId -Channel $channel
        } catch {
            $reason = Get-LacunaFailureReason -ErrorRecord $_ -DefaultReason "collection_error"
            if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound,*") {
                $reason = "channel_not_found"
            }
            Write-Missing $stateSourceId "channels_json" $channel $reason `
                "Channel state could not be collected." "channel-state"
        }
    }
    if ($channelEntries.Count -gt 0) {
        $channelsPath = Join-Path $sourcesDir "channels.json"
        try {
            Write-Utf8Json $channelsPath ([ordered]@{
                schema = "lacuna.channels/1"
                collected_utc = $collectedText
                channels = $channelEntries
            })
            Add-Source "channels" "channels_json" "sources/channels.json" `
                "Get-WinEvent -ListLog" $null $collectedText ([ordered]@{})
        } catch {
            Write-Missing "channels" "channels_json" $null "collection_error" `
                "Channel-state output could not be written." "channel-state"
        }
    } elseif ($stateChannels.Count -eq 0) {
        Write-Missing "channels" "channels_json" $null "unavailable" `
            "No channel-state targets were selected." "channel-state"
    }
}
$elevated = $null
$hostInfo = [ordered]@{}
$hostObject = [ordered]@{
    schema = "lacuna.host/1"
    collected_utc = $collectedText
}
$hostHasData = $false

if ($sourceSet.Contains("host-metadata")) {
    try {
        Add-ExecutedCommand "WindowsIdentity.GetCurrent"
        $elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $hostObject.elevated = $elevated
        $hostHasData = $true
        Add-Outcome -Family "host-metadata" -State "collected_successfully" -SourceId "host"
    } catch {
        $reason = Get-LacunaFailureReason -ErrorRecord $_ -DefaultReason "collection_error"
        Write-Missing "host" "host_json" $null $reason "Elevation state could not be collected." "host-metadata"
    }

    try {
        Add-ExecutedCommand "Get-CimInstance Win32_OperatingSystem"
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        if ($null -eq $os) {
            Write-Missing "host" "host_json" $null "unavailable" `
                "Operating-system metadata was unavailable." "host-metadata"
        } else {
            $hostInfo = [ordered]@{
                name = $env:COMPUTERNAME
                os_name = $os.Caption
                os_version = $os.Version
                build = $os.BuildNumber
                architecture = $os.OSArchitecture
                timezone = ([TimeZoneInfo]::Local.Id)
            }
            $hostObject.host = $hostInfo
            $hostHasData = $true
            Add-Outcome -Family "host-metadata" -State "collected_successfully" -SourceId "host"
        }
    } catch {
        $reason = Get-LacunaFailureReason -ErrorRecord $_ -DefaultReason "collection_error"
        Write-Missing "host" "host_json" $null $reason `
            "Operating-system metadata could not be collected." "host-metadata"
    }
}

$services = New-Object System.Collections.Generic.List[object]
if ($sourceSet.Contains("service-metadata")) {
    foreach ($serviceName in @("EventLog", "Sysmon64", "WinDefend")) {
        try {
            Add-ExecutedCommand "Get-Service"
            $service = Get-Service -Name $serviceName -ErrorAction Stop
            $services.Add([pscustomobject]@{
                name = $service.Name
                state = $service.Status.ToString()
                start_mode = $service.StartType.ToString()
            }) | Out-Null
            Add-Outcome -Family "service-metadata" -State "collected_successfully" `
                -SourceId ("service-" + $serviceName)
            $hostHasData = $true
        } catch {
            $reason = Get-LacunaFailureReason -ErrorRecord $_ -DefaultReason "unavailable"
            Write-Missing ("service-" + $serviceName) "host_json" $null $reason `
                ("Service metadata unavailable for " + $serviceName + ".") "service-metadata"
        }
    }
    if ($services.Count -gt 0) { $hostObject.services = $services }
}

$defender = $null
if ($sourceSet.Contains("defender-metadata")) {
    try {
        Add-ExecutedCommand "Get-MpComputerStatus"
        $mpStatus = Get-MpComputerStatus -ErrorAction Stop
        $defender = [ordered]@{
            available = $true
            real_time_protection_enabled = $mpStatus.RealTimeProtectionEnabled
            antivirus_enabled = $mpStatus.AntivirusEnabled
        }
        $hostHasData = $true
        Add-Outcome -Family "defender-metadata" -State "collected_successfully" -SourceId "host"
    } catch {
        $reason = Get-LacunaFailureReason -ErrorRecord $_ -DefaultReason "collection_error"
        Write-Missing "defender" "host_json" $null $reason `
            "Defender status could not be collected." "defender-metadata"
    }
    if ($null -ne $defender) { $hostObject.defender = $defender }
}

if ($sourceSet.Contains("registry-policy")) {
    $registryGroups = [ordered]@{
        winps = [ordered]@{}
        core = [ordered]@{}
    }
    $registryHasData = $false
    $registryValues = @(
        [pscustomobject]@{ group = "winps"; field = "script_block_logging"; key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"; name = "EnableScriptBlockLogging" },
        [pscustomobject]@{ group = "winps"; field = "module_logging"; key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"; name = "EnableModuleLogging" },
        [pscustomobject]@{ group = "winps"; field = "transcription"; key = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"; name = "EnableTranscripting" },
        [pscustomobject]@{ group = "core"; field = "script_block_logging"; key = "HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging"; name = "EnableScriptBlockLogging" },
        [pscustomobject]@{ group = "core"; field = "module_logging"; key = "HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging"; name = "EnableModuleLogging" },
        [pscustomobject]@{ group = "core"; field = "transcription"; key = "HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription"; name = "EnableTranscripting" }
    )
    foreach ($item in $registryValues) {
        try {
            Add-ExecutedCommand "Get-ItemProperty"
            $setting = Get-ItemProperty -LiteralPath $item.key -Name $item.name -ErrorAction Stop
            $value = $setting.($item.name)
            if ($value -ne 0 -and $value -ne 1) {
                Write-Missing ("registry-" + $item.group + "-" + $item.field) "host_json" $null `
                    "unsupported" "Policy value had an unsupported representation." "registry-policy"
                continue
            }
            $registryGroups[$item.group][$item.field] = ($value -eq 1)
            Add-Outcome -Family "registry-policy" -State "collected_successfully" `
                -SourceId ("registry-" + $item.group + "-" + $item.field)
            $hostHasData = $true
            $registryHasData = $true
        } catch {
            $reason = Get-LacunaFailureReason -ErrorRecord $_ -DefaultReason "unavailable"
            Write-Missing ("registry-" + $item.group + "-" + $item.field) "host_json" $null `
                $reason "PowerShell policy value could not be collected." "registry-policy"
        }
    }
    if ($registryHasData) { $hostObject.powershell = $registryGroups }
}

if ($hostHasData) {
    $hostPath = Join-Path $sourcesDir "host.json"
    try {
        Write-Utf8Json $hostPath $hostObject
        Add-Source "host" "host_json" "sources/host.json" `
            "Selected host, service, Defender, and PowerShell policy metadata" `
            $null $collectedText ([ordered]@{})
    } catch {
        Write-Missing "host" "host_json" $null "collection_error" `
            "Host metadata output could not be written." "host-metadata"
    }
}

if ($sourceSet.Contains("prefetch-metadata")) {
    $prefetchDir = Join-Path $env:SystemRoot "Prefetch"
    $fileEntries = New-Object System.Collections.Generic.List[object]
    try {
        Add-ExecutedCommand "Get-ChildItem Prefetch"
        $files = Get-ChildItem -LiteralPath $prefetchDir -Filter "*.pf" -File -ErrorAction Stop
        foreach ($file in $files) {
            $fileEntries.Add([pscustomobject]@{
                name = $file.Name
                path = $file.FullName
                size = [int64]$file.Length
                created_utc = (Get-UtcText $file.CreationTimeUtc)
                modified_utc = (Get-UtcText $file.LastWriteTimeUtc)
                accessed_utc = (Get-UtcText $file.LastAccessTimeUtc)
            }) | Out-Null
        }
        $prefetchObject = [ordered]@{
            schema = "lacuna.file_listing/1"
            artifact = "prefetch"
            root = $prefetchDir
            collected_utc = $collectedText
            files = $fileEntries
        }
        $prefetchPath = Join-Path $sourcesDir "prefetch.json"
        Write-Utf8Json $prefetchPath $prefetchObject
        Add-Source "prefetch" "file_listing_json" "sources/prefetch.json" `
            "Get-ChildItem Prefetch metadata" $null $collectedText ([ordered]@{})
        Add-Outcome -Family "prefetch-metadata" -State "collected_successfully" `
            -SourceId "prefetch"
    } catch {
        $reason = Get-LacunaFailureReason -ErrorRecord $_ -DefaultReason "unavailable"
        Write-Missing "prefetch" "file_listing_json" $null $reason `
            "Prefetch metadata could not be collected." "prefetch-metadata"
    }
}

$windowText = [ordered]@{
    start_utc = Get-UtcText $startUtc
    end_utc = Get-UtcText $endUtc
}
$selectedFamilies = @($availableFamilies | Where-Object { $sourceSet.Contains($_) })
$excludedFamilies = @($availableFamilies | Where-Object { -not $sourceSet.Contains($_) })
$selectedEventChannels = @()
if ($sourceSet.Contains("event-logs")) {
    $selectedEventChannels = @($channelList.ToArray())
}
$excludedDefaultChannels = @(
    $defaultChannels | Where-Object { -not $seenChannels.Contains($_) }
)
if (-not $sourceSet.Contains("event-logs")) {
    $excludedDefaultChannels = @($defaultChannels)
}
$requestedFamilies = $null
if (-not $legacyMode) { $requestedFamilies = @($sourceList.ToArray()) }
$complete = $excludedFamilies.Count -eq 0
foreach ($outcome in $outcomes) {
    if ($outcome.state -ne "collected_successfully") { $complete = $false }
}
if ($hasTruncatedEventExport) { $complete = $false }

$commandList = $executedCommands.ToArray()
$missingList = $missing.ToArray()
$outcomeList = $outcomes.ToArray()
$sourceListForManifest = $sources.ToArray()
$selectionRecord = [ordered]@{
    mode = $sourceMode
    requested_source_families = $requestedFamilies
    selected_source_families = $selectedFamilies
    excluded_source_families = $excludedFamilies
    selected_event_channels = $selectedEventChannels
    excluded_default_event_channels = $excludedDefaultChannels
}
$manifest = [ordered]@{
    schema = "lacuna.bundle/1"
    bundle_id = [guid]::NewGuid().ToString()
    created_utc = $collectedText
    tool = [ordered]@{ name = "lacuna-collector"; version = "1.0.0" }
    host = $hostInfo
    window = $windowText
    collection = [ordered]@{
        elevated = $elevated
        complete = $complete
        commands = $commandList
        missing = $missingList
        outcomes = $outcomeList
        selection = $selectionRecord
        notes = "Lacuna read-only Windows collection."
    }
    sources = $sourceListForManifest
}
$manifestPath = Join-Path $resolvedOutput "manifest.json"
$manifestTemp = Join-Path $resolvedOutput "manifest.json.tmp"
try {
    $rootEntries = @([System.IO.Directory]::EnumerateFileSystemEntries($resolvedOutput))
    $inventoryError = $null
    if ($rootEntries.Count -ne 1 -or $rootEntries[0] -ne $sourcesDir) {
        $inventoryError = "Output directory changed during collection; refusing to finalize a mixed bundle."
    }
    $expectedFiles = New-Object "System.Collections.Generic.HashSet[string]" ([StringComparer]::OrdinalIgnoreCase)
    foreach ($source in $sources) {
        if (-not ([string]$source.path).StartsWith("sources/", [StringComparison]::OrdinalIgnoreCase)) {
            $inventoryError = "Manifest source path is outside the sources directory."
            continue
        }
        $relativeSourcePath = $source.path.Substring("sources/".Length)
        $expectedFiles.Add($relativeSourcePath.Replace("/", [string][System.IO.Path]::DirectorySeparatorChar)) | Out-Null
    }
    $actualFiles = New-Object "System.Collections.Generic.HashSet[string]" ([StringComparer]::OrdinalIgnoreCase)
    foreach ($file in [System.IO.Directory]::EnumerateFiles($sourcesDir, "*", [System.IO.SearchOption]::AllDirectories)) {
        $relative = $file.Substring($sourcesDir.Length).TrimStart("\")
        $actualFiles.Add($relative) | Out-Null
    }
    if ($actualFiles.Count -ne $expectedFiles.Count) {
        $inventoryError = "Collected file inventory does not match manifest source entries."
    }
    foreach ($file in $actualFiles) {
        if (-not $expectedFiles.Contains($file)) {
            $inventoryError = "Collected file inventory does not match manifest source entries."
        }
    }
} catch {
    Stop-Collector ("Output inventory could not be validated before manifest creation: " + $_.Exception.Message) 4
}
if ($inventoryError) { Stop-Collector $inventoryError 4 }
Write-Utf8Json $manifestTemp $manifest
[System.IO.File]::Move($manifestTemp, $manifestPath)
Write-Output ("Bundle written: " + $resolvedOutput)
exit 0
