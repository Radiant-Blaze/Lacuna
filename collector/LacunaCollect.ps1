#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputDir,
    [Parameter(Mandatory = $true)][string]$StartTime,
    [Parameter(Mandatory = $true)][string]$EndTime,
    [string]$Channels = "Security,System,Microsoft-Windows-Sysmon/Operational,Microsoft-Windows-PowerShell/Operational,PowerShellCore/Operational,Microsoft-Windows-Windows Defender/Operational",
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
        return $dto.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    } catch {
        return $null
    }
}

function Write-Utf8Json {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][object]$Object)
    $json = $Object | ConvertTo-Json -Depth 20
    [System.IO.File]::WriteAllText($Path, $json + "`n", $utf8)
}

function Write-Missing {
    param([string]$SourceId, [string]$Kind, [string]$Channel, [string]$Reason, [string]$Detail)
    $entry = [ordered]@{ source_id = $SourceId; kind = $Kind; reason = $Reason }
    if ($Channel) { $entry.channel = $Channel }
    if ($Detail) { $entry.detail = $Detail }
    $script:missing.Add([pscustomobject]$entry) | Out-Null
}

if ($null -eq $MaxEventsPerChannel -or $MaxEventsPerChannel -le 0) {
    Write-Error "MaxEventsPerChannel must be positive."; exit 2
}
if (Test-ControlCharacters $Channels) {
    Write-Error "Channel names contain control characters."; exit 2
}

$started = [datetimeoffset]::Parse($StartTime, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
$ended = [datetimeoffset]::Parse($EndTime, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal)
$startUtc = $started.ToUniversalTime()
$endUtc = $ended.ToUniversalTime()
if ($startUtc -ge $endUtc) { Write-Error "StartTime must be before EndTime."; exit 2 }

$channelList = New-Object System.Collections.Generic.List[string]
$seenChannels = New-Object "System.Collections.Generic.HashSet[string]" ([StringComparer]::OrdinalIgnoreCase)
foreach ($channelName in $Channels.Split(",")) {
    $name = $channelName.Trim()
    if ($name.Length -eq 0) { continue }
    if (Test-ControlCharacters $name) { Write-Error "Channel name contains control characters."; exit 2 }
    if ($name.Length -gt 512) { Write-Error "Channel name is too long."; exit 2 }
    if ($seenChannels.Add($name)) { $channelList.Add($name) }
}
if ($channelList.Count -eq 0) { Write-Error "At least one channel is required."; exit 2 }

$resolvedOutput = [System.IO.Path]::GetFullPath($OutputDir)
if (Test-Path -LiteralPath $resolvedOutput) {
    $outputItem = Get-Item -LiteralPath $resolvedOutput -Force
    if (($outputItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-Error "Refusing to use an output directory that is a reparse point."; exit 2
    }
}
if (Test-Path -LiteralPath (Join-Path $resolvedOutput "manifest.json")) {
    Write-Error "Refusing to overwrite an existing manifest.json."; exit 2
}
$sourcesCandidate = Join-Path $resolvedOutput "sources"
if (Test-Path -LiteralPath $sourcesCandidate) {
    $sourcesItem = Get-Item -LiteralPath $sourcesCandidate -Force
    if (($sourcesItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-Error "Refusing to use a sources directory that is a reparse point."; exit 2
    }
}
if ($DryRun) {
    Write-Output "Collector plan (dry run)"
    Write-Output ("  Output: " + $resolvedOutput)
    Write-Output ("  Window: " + $startUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture) + " .. " + $endUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture))
    Write-Output ("  Channels: " + ($channelList -join ", "))
    Write-Output "  Would write: manifest.json and sources/*"
    Write-Output "  No files were written."
    exit 0
}

[System.IO.Directory]::CreateDirectory($resolvedOutput) | Out-Null
$sourcesDir = Join-Path $resolvedOutput "sources"
[System.IO.Directory]::CreateDirectory($sourcesDir) | Out-Null

$missing = New-Object System.Collections.Generic.List[object]
$sources = New-Object System.Collections.Generic.List[object]
$collectedUtc = [datetimeoffset]::UtcNow
$collectedText = $collectedUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)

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

$canonicalChannels = [ordered]@{
    "Security" = "evtx-security"
    "System" = "evtx-system"
    "Microsoft-Windows-Sysmon/Operational" = "evtx-sysmon"
    "Microsoft-Windows-PowerShell/Operational" = "evtx-powershell"
    "PowerShellCore/Operational" = "evtx-powershell-core"
    "Microsoft-Windows-Windows Defender/Operational" = "evtx-defender"
}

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
        $log = Get-WinEvent -ListLog $channel -ErrorAction Stop
        if (-not $log -or $log.Count -eq 0) {
            Write-Missing $sourceId "evtx_xml" $channel "channel_not_found" "The channel was not found."
            continue
        }
        $logEntry = $log | Select-Object -First 1
        if ($logEntry.IsEnabled -eq $false) {
            Write-Missing $sourceId "evtx_xml" $channel "channel_disabled" "The channel is disabled."
            continue
        }
    } catch {
        Write-Missing $sourceId "evtx_xml" $channel "channel_not_found" "The channel could not be listed."
        continue
    }

    $settings = New-Object System.Xml.XmlWriterSettings
    $settings.Encoding = $utf8
    $settings.OmitXmlDeclaration = $false
    $settings.Indent = $false
    $writer = [System.Xml.XmlWriter]::Create($fullPath, $settings)
    $recordCount = 0
    try {
        $writer.WriteStartDocument()
        $writer.WriteStartElement("Events")
        try {
            $events = Get-WinEvent -FilterHashtable @{
                LogName = $channel
                StartTime = $startUtc
                EndTime = $endUtc
            } -Oldest -MaxEvents $MaxEventsPerChannel -ErrorAction Stop
            foreach ($event in $events) {
                $writer.WriteRaw($event.ToXml())
                $recordCount++
            }
        } catch [Exception] {
            if ($_.Exception.Message -match "No events were found|NoMatchingEventsFound") {
                $events = @()
            } else {
                throw
            }
        }
        $writer.WriteEndElement()
        $writer.WriteEndDocument()
    } catch {
        $writer.Dispose()
        if (Test-Path -LiteralPath $fullPath) { [System.IO.File]::Delete($fullPath) }
        Write-Missing $sourceId "evtx_xml" $channel "collection_error" "Event export failed."
        continue
    } finally {
        if ($writer.WriteState -ne [System.Xml.WriteState]::Closed) { $writer.Dispose() }
    }
    Write-Output ("  " + $channel + ": " + $recordCount + " events")
    Add-Source $sourceId "evtx_xml" $relativePath ("Get-WinEvent -FilterHashtable {LogName=" + $channel + "}") $channel $collectedText ([ordered]@{ record_count = $recordCount })
}

$auditPath = Join-Path $sourcesDir "auditpol.csv"
try {
    $auditResult = & auditpol.exe /get /category:* /r
    if ($LASTEXITCODE -ne 0) { throw "auditpol exit code $LASTEXITCODE" }
    [System.IO.File]::WriteAllText($auditPath, (($auditResult -join "`r`n") + "`r`n"), $utf8)
    Add-Source "auditpol" "auditpol_csv" "sources/auditpol.csv" "auditpol.exe /get /category:* /r" $null $collectedText ([ordered]@{})
} catch {
    Write-Missing "auditpol" "auditpol_csv" $null "collection_error" "Audit policy could not be collected."
}

$channelNames = New-Object System.Collections.Generic.List[string]
foreach ($channel in $channelList) { $channelNames.Add($channel) }
foreach ($channel in @("Security","System","Microsoft-Windows-Sysmon/Operational","Microsoft-Windows-PowerShell/Operational","PowerShellCore/Operational","Microsoft-Windows-Windows Defender/Operational")) {
    if (-not $channelNames.Contains($channel)) { $channelNames.Add($channel) }
}
$channelEntries = New-Object System.Collections.Generic.List[object]
foreach ($channel in $channelNames) {
    try {
        $log = Get-WinEvent -ListLog $channel -ErrorAction Stop | Select-Object -First 1
        if ($log) {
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
        }
    } catch {
        # Missing channel state is recorded in the manifest's missing list below.
    }
}
$channelsObject = [ordered]@{ schema = "lacuna.channels/1"; collected_utc = $collectedText; channels = $channelEntries }
$channelsPath = Join-Path $sourcesDir "channels.json"
Write-Utf8Json $channelsPath $channelsObject
Add-Source "channels" "channels_json" "sources/channels.json" "Get-WinEvent -ListLog" $null $collectedText ([ordered]@{})

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$hostInfo = [ordered]@{}
if ($os) {
    $hostInfo.name = $env:COMPUTERNAME
    $hostInfo.os_name = $os.Caption
    $hostInfo.os_version = $os.Version
    $hostInfo.build = $os.BuildNumber
    $hostInfo.architecture = $os.OSArchitecture
    $hostInfo.timezone = ([TimeZoneInfo]::Local.Id)
}
$services = New-Object System.Collections.Generic.List[object]
foreach ($serviceName in @("EventLog","Sysmon64","WinDefend")) {
    try {
        $service = Get-Service -Name $serviceName -ErrorAction Stop
        $services.Add([pscustomobject]@{ name = $service.Name; state = $service.Status.ToString(); start_mode = $service.StartType.ToString() }) | Out-Null
    } catch { }
}
$defender = [ordered]@{ available = $false; real_time_protection_enabled = $null; antivirus_enabled = $null }
try {
    $mpStatus = Get-MpComputerStatus -ErrorAction Stop
    $defender.available = $true
    $defender.real_time_protection_enabled = $mpStatus.RealTimeProtectionEnabled
    $defender.antivirus_enabled = $mpStatus.AntivirusEnabled
} catch { }

function Get-DwordSetting {
    param([string]$KeyPath, [string]$ValueName)
    try {
        $item = Get-ItemProperty -LiteralPath $KeyPath -Name $ValueName -ErrorAction Stop
        $value = $item.$ValueName
        if ($value -eq 1) { return $true }
        if ($value -eq 0) { return $false }
    } catch { }
    return $null
}

$winpsScript = Get-DwordSetting "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging"
$winpsModule = Get-DwordSetting "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" "EnableModuleLogging"
$winpsTranscript = Get-DwordSetting "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription" "EnableTranscripting"
$coreScript = Get-DwordSetting "HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging" "EnableScriptBlockLogging"
$coreModule = Get-DwordSetting "HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging" "EnableModuleLogging"
$coreTranscript = Get-DwordSetting "HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription" "EnableTranscripting"$powershellConfig = [ordered]@{
    winps = [ordered]@{ script_block_logging = $null; module_logging = $null; transcription = $null }
    core = [ordered]@{ script_block_logging = $null; module_logging = $null; transcription = $null }
}
$hostObject = [ordered]@{
    schema = "lacuna.host/1"
    collected_utc = $collectedText
    elevated = $elevated
    host = $hostInfo
    services = $services
    defender = $defender
    powershell = $powershellConfig
    artifacts = [ordered]@{
        prefetch = [ordered]@{ present = $false; directory = $env:SystemRoot + "\Prefetch"; file_count = 0 }
        amcache = [ordered]@{ present = $false; path = $null; size = $null }
        srum = [ordered]@{ present = $false; path = $null; size = $null }
        usn = [ordered]@{ present = $false }
    }
}
$hostPath = Join-Path $sourcesDir "host.json"
Write-Utf8Json $hostPath $hostObject
Add-Source "host" "host_json" "sources/host.json" "Win32_OperatingSystem/Service/Defender snapshot" $null $collectedText ([ordered]@{})

$prefetchDir = Join-Path $env:SystemRoot "Prefetch"
$fileEntries = New-Object System.Collections.Generic.List[object]
try {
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
    Add-Source "prefetch" "file_listing_json" "sources/prefetch.json" "Get-ChildItem Prefetch metadata" $null $collectedText ([ordered]@{})
} catch {
    Write-Missing "prefetch" "file_listing_json" $null "access_denied" "Prefetch listing could not be read."
}

$windowText = [ordered]@{
    start_utc = $startUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
    end_utc = $endUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture)
}
$manifest = [ordered]@{
    schema = "lacuna.bundle/1"
    bundle_id = [guid]::NewGuid().ToString()
    created_utc = $collectedText
    tool = [ordered]@{ name = "lacuna-collector"; version = "0.1.0" }
    host = $hostInfo
    window = $windowText
    collection = [ordered]@{
        elevated = $elevated
        commands = @(
            "Get-WinEvent -ListLog",
            "Get-WinEvent -FilterHashtable",
            "auditpol.exe /get /category:* /r"
        )
        missing = $missing
        notes = "Lacuna read-only Windows collection."
    }
    sources = $sources
}
$manifestPath = Join-Path $resolvedOutput "manifest.json"
$manifestTemp = Join-Path $resolvedOutput "manifest.json.tmp"
Write-Utf8Json $manifestTemp $manifest
Move-Item -LiteralPath $manifestTemp -Destination $manifestPath
Write-Output ("Bundle written: " + $resolvedOutput)
exit 0
