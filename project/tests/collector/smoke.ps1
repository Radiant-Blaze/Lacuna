# Lacuna collector smoke test
[CmdletBinding()]
param(
    [string]$OutputDir = (Join-Path ([System.IO.Path]::GetTempPath()) ("lacuna-smoke-" + [guid]::NewGuid().ToString("N")))
)

$ErrorActionPreference = "Stop"
$scriptRoot = Split-Path -Parent $PSScriptRoot
$collector = Join-Path $scriptRoot "LacunaCollect.ps1"
& $collector -OutputDir $OutputDir -StartTime "2026-11-23T00:00:00Z" -EndTime "2026-11-30T00:00:00Z" -Channels "Application" -MaxEventsPerChannel 20
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if (-not (Test-Path -LiteralPath (Join-Path $OutputDir "manifest.json"))) { exit 4 }
Write-Output ("Smoke output: " + $OutputDir)
