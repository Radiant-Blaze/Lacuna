#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$InstallDirectory = (Join-Path $env:LOCALAPPDATA 'Programs\Lacuna'),
    [switch]$SkipPathUpdate
)

$ErrorActionPreference = 'Stop'
$source = [System.IO.Path]::GetFullPath($PSScriptRoot)
$target = [System.IO.Path]::GetFullPath($InstallDirectory)
$parent = Split-Path -Parent $target

function Send-UserPathChange {
    if (-not ('LacunaEnvironmentChange' -as [type])) {
        Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class LacunaEnvironmentChange {
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr SendMessageTimeout(
        IntPtr window, uint message, UIntPtr wParam, string lParam,
        uint flags, uint timeout, out UIntPtr result);
}
'@
    }
    $result = [UIntPtr]::Zero
    [void][LacunaEnvironmentChange]::SendMessageTimeout(
        [IntPtr]0xffff,
        0x001a,
        [UIntPtr]::Zero,
        'Environment',
        0x0002,
        5000,
        [ref]$result
    )
}

foreach ($required in @(
        'Lacuna.exe',
        'lacuna.cmd',
        'release-manifest.json',
        'SHA256SUMS.txt',
        'Verify-LacunaRelease.ps1'
    )) {
    if (-not (Test-Path -LiteralPath (Join-Path $source $required) -PathType Leaf)) {
        throw "Release is incomplete; required file is missing: $required"
    }
}
if (Test-Path -LiteralPath $target) {
    throw "Install target already exists; refusing to overwrite: $target"
}
if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
}

$verifier = Join-Path $source 'Verify-LacunaRelease.ps1'
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $powershell -PathType Leaf)) {
    throw "Windows PowerShell 5.1 was not found: $powershell"
}
$verify = Start-Process -FilePath $powershell -ArgumentList @(
    '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-File', ('"{0}"' -f $verifier),
    '-ReleaseDirectory', ('"{0}"' -f $source)
) -Wait -PassThru -NoNewWindow
if ($verify.ExitCode -ne 0) {
    throw "Release verification failed with exit code $($verify.ExitCode)."
}

$stage = Join-Path $parent ('.Lacuna-install-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    foreach ($item in Get-ChildItem -LiteralPath $source -Force) {
        Copy-Item -LiteralPath $item.FullName -Destination $stage -Recurse -Force
    }
    Move-Item -LiteralPath $stage -Destination $target

    if (-not $SkipPathUpdate) {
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
        $entries = @($userPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $targetKey = $target.TrimEnd('\').ToLowerInvariant()
        if (-not @($entries | Where-Object { $_.Trim().TrimEnd('\').ToLowerInvariant() -eq $targetKey }).Count) {
            $entries += $target
            $userKey.SetValue('Path', ($entries -join ';'), $pathKind)
            Send-UserPathChange
        }
        $userKey.Dispose()
        $processEntries = @($env:Path -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if (-not @($processEntries | Where-Object { $_.Trim().TrimEnd('\').ToLowerInvariant() -eq $targetKey }).Count) {
            $env:Path = (@($processEntries) + $target) -join ';'
        }
    }
} catch {
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $target) {
        Remove-Item -LiteralPath $target -Recurse -Force -ErrorAction SilentlyContinue
    }
    throw
}

Write-Output "Lacuna installed to $target"
if ($SkipPathUpdate) {
    Write-Output 'PATH was not changed (SkipPathUpdate was specified).'
} else {
    Write-Output 'The user PATH was updated. Open a new terminal to use lacuna.'
}
