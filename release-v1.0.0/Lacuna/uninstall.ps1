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
    $userKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    if ($null -eq $userKey) {
        $userKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    }
    if ($null -eq $userKey) {
        throw 'Could not open the current-user environment registry key.'
    }
    $userPath = $userKey.GetValue(
        'Path',
        $null,
        [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
    )
    $pathKind = if ($null -eq $userPath) {
        [Microsoft.Win32.RegistryValueKind]::String
    } else {
        $userKey.GetValueKind('Path')
    }
    $entries = @($userPath -split ';' | Where-Object {
        -not [string]::IsNullOrWhiteSpace($_) -and
        $_.Trim().TrimEnd('\').ToLowerInvariant() -ne $targetKey
    })
    if ($null -eq $userPath) {
        $userKey.DeleteValue('Path', $false)
    } else {
        $userKey.SetValue('Path', ($entries -join ';'), $pathKind)
    }
    $userKey.Dispose()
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
