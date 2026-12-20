[CmdletBinding()]
param(
    [string]$ReleaseDirectory = $PSScriptRoot
)

$ErrorActionPreference = "Stop"

function Assert-ReleaseRelativePath {
    param([Parameter(Mandatory = $true)][string]$RelativePath)
    if (
        [string]::IsNullOrWhiteSpace($RelativePath) -or
        $RelativePath.Contains('\') -or
        $RelativePath.Contains(':') -or
        $RelativePath.StartsWith('/') -or
        $RelativePath -match '[\x00-\x1f\x7f<>:"|?*]'
    ) {
        throw "Invalid release path."
    }
    foreach ($part in $RelativePath.Split('/')) {
        if (
            $part -in @('', '.', '..') -or
            $part.EndsWith('.') -or
            $part.EndsWith(' ') -or
            $part.Split('.')[0].ToUpperInvariant() -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$'
        ) {
            throw "Invalid release path."
        }
    }
}

function Get-ReleaseFiles {
    param([Parameter(Mandatory = $true)][string]$Root)
    $files = New-Object 'System.Collections.Generic.List[string]'
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        foreach ($entry in [System.IO.Directory]::EnumerateFileSystemEntries($directory)) {
            $attributes = [System.IO.File]::GetAttributes($entry)
            if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Release contains a reparse point."
            }
            if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
                $pending.Push($entry)
            } else {
                $files.Add($entry.Substring($Root.Length).TrimStart('\').Replace('\', '/'))
                if ($files.Count -gt 100000) {
                    throw "Release contains too many files."
                }
            }
        }
    }
    return $files
}

function Get-ReleaseSha256 {
    param([Parameter(Mandatory = $true)][string]$Path)
    $algorithm = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $formatted = [System.BitConverter]::ToString($algorithm.ComputeHash($stream))
        return $formatted.Replace('-', '').ToLowerInvariant()
    } finally {
        $stream.Dispose()
        $algorithm.Dispose()
    }
}

function Assert-NoReparsePath {
    param(
        [Parameter(Mandatory = $true)][string]$Root,
        [Parameter(Mandatory = $true)][string]$RelativePath
    )
    $current = $Root
    foreach ($part in $RelativePath.Split('/')) {
        $current = Join-Path $current $part
        $attributes = [System.IO.File]::GetAttributes($current)
        if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Release path contains a reparse point."
        }
    }
}

try {
    $root = [System.IO.Path]::GetFullPath($ReleaseDirectory).TrimEnd('\')
    if (-not $root) { throw "Invalid release directory." }
    if (-not [System.IO.Directory]::Exists($root)) {
        throw "Release directory does not exist."
    }
    if (
        ([System.IO.File]::GetAttributes($root) -band
            [System.IO.FileAttributes]::ReparsePoint) -ne 0
    ) {
        throw "Release directory must not be a reparse point."
    }
    $actualPaths = New-Object 'System.Collections.Generic.HashSet[string]' `
        ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($relative in (Get-ReleaseFiles $root)) {
        if (-not $actualPaths.Add($relative)) {
            throw "Duplicate case-insensitive path in release."
        }
    }
    $manifestPath = Join-Path $root 'release-manifest.json'
    $checksumsPath = Join-Path $root 'SHA256SUMS.txt'
    Assert-NoReparsePath $root 'release-manifest.json'
    Assert-NoReparsePath $root 'SHA256SUMS.txt'
    if (
        (Get-Item -LiteralPath $manifestPath).Length -gt 4MB -or
        (Get-Item -LiteralPath $checksumsPath).Length -gt 4MB
    ) {
        throw "Release metadata exceeds the 4 MiB limit."
    }
    $manifest = [System.IO.File]::ReadAllText(
        $manifestPath,
        [System.Text.Encoding]::UTF8
    ) | ConvertFrom-Json
    if (
        $manifest.schema -notin @('lacuna.release/1', 'lacuna.release/2') -or
        $manifest.product -ne 'Lacuna' -or
        $manifest.version -ne '1.0.0' -or
        $manifest.target -ne 'windows-x64'
    ) {
        throw "Unsupported release manifest."
    }
    if ($manifest.schema -eq 'lacuna.release/2') {
        $environment = $manifest.build_environment
        if (
            $environment.source_revision -notmatch '^[0-9a-fA-F]{40,64}$' -or
            -not ($environment.source_tree_dirty -is [bool]) -or
            [string]::IsNullOrWhiteSpace([string]$environment.build_command) -or
            $environment.build_command.Length -gt 1024
        ) {
            throw "Invalid release provenance metadata."
        }
        $sourceChanges = @($environment.source_changes)
        if ([bool]$environment.source_tree_dirty -ne ($sourceChanges.Count -gt 0)) {
            throw "Source dirty flag does not match the source change inventory."
        }
        $seenSourceChanges = New-Object 'System.Collections.Generic.HashSet[string]' `
            ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($change in $sourceChanges) {
            $relative = [string]$change.path
            Assert-ReleaseRelativePath $relative
            if (-not $seenSourceChanges.Add($relative)) {
                throw "Duplicate path in source change inventory."
            }
            if (
                $change.state -notin @('file', 'symlink', 'deleted') -or
                ($change.state -eq 'deleted' -and $null -ne $change.sha256) -or
                ($change.state -ne 'deleted' -and $change.sha256 -notmatch '^[0-9a-f]{64}$')
            ) {
                throw "Invalid source change record."
            }
        }
        $buildTimestamp = [DateTimeOffset]::MinValue
        if (
            -not [DateTimeOffset]::TryParse(
                [string]$environment.build_timestamp_utc,
                [ref]$buildTimestamp
            ) -or
            -not $environment.dependency_inventory -or
            -not $environment.build_inputs -or
            -not $environment.embedded_resources
        ) {
            throw "Invalid release build inventory metadata."
        }
        foreach ($record in @($environment.build_inputs)) {
            Assert-ReleaseRelativePath ([string]$record.path)
            if ($record.sha256 -notmatch '^[0-9a-f]{64}$') {
                throw "Invalid build input checksum."
            }
        }
        foreach ($resource in @($environment.embedded_resources)) {
            Assert-ReleaseRelativePath ([string]$resource.source)
            Assert-ReleaseRelativePath ([string]$resource.destination)
            if ($resource.sha256 -notmatch '^[0-9a-f]{64}$') {
                throw "Invalid embedded resource checksum."
            }
        }
    }

    $expected = New-Object 'System.Collections.Generic.Dictionary[string,string]' `
        ([System.StringComparer]::OrdinalIgnoreCase)
    $manifestPaths = New-Object 'System.Collections.Generic.HashSet[string]' `
        ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($file in $manifest.files) {
        $relative = [string]$file.path
        Assert-ReleaseRelativePath $relative
        if (-not $manifestPaths.Add($relative)) {
            throw "Duplicate release manifest path."
        }
        if (
            $file.size -lt 0 -or
            $file.sha256 -notmatch '^[0-9a-f]{64}$'
        ) {
            throw "Invalid release manifest file record."
        }
        Assert-NoReparsePath $root $relative
        $candidate = [System.IO.Path]::GetFullPath(
            (Join-Path $root ($relative.Replace('/', '\')))
        )
        $prefix = $root + [System.IO.Path]::DirectorySeparatorChar
        if (-not $candidate.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Release path escapes its directory."
        }
        $item = Get-Item -LiteralPath $candidate -Force
        if (
            ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or
            $item.PSIsContainer -or
            $item.Length -ne [long]$file.size
        ) {
            throw "Release file type or size mismatch: $relative"
        }
        $actualHash = Get-ReleaseSha256 $candidate
        if ($actualHash -ne $file.sha256) {
            throw "Release file hash mismatch: $relative"
        }
        $expected.Add($relative, $file.sha256)
    }
    $manifestHash = Get-ReleaseSha256 $manifestPath
    $expected.Add('release-manifest.json', $manifestHash)

    $expected.Add('SHA256SUMS.txt', '')
    if ($actualPaths.Count -ne $expected.Count) {
        throw "Unexpected or missing release files."
    }
    foreach ($relative in $actualPaths) {
        if (-not $expected.ContainsKey($relative)) {
            throw "Unexpected release file: $relative"
        }
    }

    $checksums = New-Object 'System.Collections.Generic.Dictionary[string,string]' `
        ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($line in [System.IO.File]::ReadAllLines($checksumsPath, [System.Text.Encoding]::UTF8)) {
        if ($line.Length -lt 67 -or $line.Substring(64, 2) -ne '  ') {
            throw "Invalid checksum line."
        }
        $hash = $line.Substring(0, 64)
        $relative = $line.Substring(66)
        Assert-ReleaseRelativePath $relative
        if ($hash -notmatch '^[0-9a-f]{64}$' -or $checksums.ContainsKey($relative)) {
            throw "Invalid or duplicate checksum entry."
        }
        $checksums.Add($relative, $hash)
    }
    $expected.Remove('SHA256SUMS.txt') | Out-Null
    if ($checksums.Count -ne $expected.Count) {
        throw "Checksum inventory does not match the release manifest."
    }
    foreach ($relative in $expected.Keys) {
        if (
            -not $checksums.ContainsKey($relative) -or
            $checksums[$relative] -ne $expected[$relative]
        ) {
            throw "Checksum inventory mismatch: $relative"
        }
    }
    Write-Output "Release integrity verified: $($manifest.files.Count) files; Lacuna $($manifest.version)."
    exit 0
} catch {
    [Console]::Error.WriteLine("Release verification failed: $($_.Exception.Message)")
    exit 1
}
