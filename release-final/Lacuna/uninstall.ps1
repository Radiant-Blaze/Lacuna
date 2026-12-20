#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$InstallDirectory = (Join-Path $env:LOCALAPPDATA 'Programs\Lacuna'),
    [switch]$SkipPathUpdate
)

$ErrorActionPreference = 'Stop'
$target = [System.IO.Path]::GetFullPath($InstallDirectory)
if (-not (Test-Path -LiteralPath $target -PathType Container)) {
    throw "Lacuna installation directory not found: $target"
}
if (-not (Test-Path -LiteralPath (Join-Path $target 'release-manifest.json') -PathType Leaf)) {
    throw "Refusing to remove a directory without a Lacuna release manifest: $target"
}

if (-not $SkipPathUpdate) {
    $targetKey = $target.TrimEnd('\').ToLowerInvariant()
    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $entries = @($userPath -split ';' | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_) -and
        $_.Trim().TrimEnd('\').ToLowerInvariant() -ne $targetKey
    })
    [Environment]::SetEnvironmentVariable('Path', ($entries -join ';'), 'User')
    $processEntries = @($env:Path -split ';' | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_) -and
        $_.Trim().TrimEnd('\').ToLowerInvariant() -ne $targetKey
    })
    $env:Path = $processEntries -join ';'
}

Remove-Item -LiteralPath $target -Recurse -Force
Write-Output "Lacuna removed from $target"
if (-not $SkipPathUpdate) {
    Write-Output 'The user PATH entry was removed. Open a new terminal to refresh command lookup.'
}
