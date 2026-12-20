#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,
    [int]$TimeoutSeconds = 300
)

$ErrorActionPreference = 'Stop'
$repositoryRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$sandboxExecutable = Join-Path $env:windir 'System32\WindowsSandbox.exe'
$pythonConfig = Join-Path $repositoryRoot '.venv\pyvenv.cfg'
$guestOutput = 'C:\Lacuna\out'
$guestBootstrapper = 'C:\Lacuna\repo\scripts\release\run_sandbox_guest_bootstrap.ps1'
$output = [System.IO.Path]::GetFullPath($OutputDirectory)

if (-not (Test-Path -LiteralPath $sandboxExecutable -PathType Leaf)) {
    throw "Windows Sandbox executable not found: $sandboxExecutable"
}
if (-not (Test-Path -LiteralPath $pythonConfig -PathType Leaf)) {
    throw "Repository Python environment configuration not found: $pythonConfig"
}
if ($TimeoutSeconds -lt 30) {
    throw 'TimeoutSeconds must be at least 30.'
}
$pythonHomeLine = Get-Content -LiteralPath $pythonConfig |
    Where-Object { $_ -match '^\s*home\s*=' } |
    Select-Object -First 1
$pythonHomeMatch = if ($null -ne $pythonHomeLine) {
    [System.Text.RegularExpressions.Regex]::Match(
        $pythonHomeLine,
        '^\s*home\s*=\s*(.+?)\s*$'
    )
}
if ($null -eq $pythonHomeMatch -or -not $pythonHomeMatch.Success) {
    throw "Could not determine the base Python installation from $pythonConfig"
}
$pythonHome = $pythonHomeMatch.Groups[1].Value.Trim()
$pythonExecutable = Join-Path $pythonHome 'python.exe'
if (-not (Test-Path -LiteralPath $pythonExecutable -PathType Leaf)) {
    throw "Repository base Python executable not found: $pythonExecutable"
}
if (Test-Path -LiteralPath $output) {
    if (-not (Test-Path -LiteralPath $output -PathType Container)) {
        throw 'OutputDirectory must be a directory.'
    }
    if (@(Get-ChildItem -LiteralPath $output -Force).Count -gt 0) {
        throw 'OutputDirectory must be empty; existing output will not be overwritten.'
    }
} else {
    New-Item -ItemType Directory -Path $output -Force | Out-Null
}

$configurationDirectory = Join-Path (
    Split-Path -Parent $output
) ("lacuna-v09-sandbox-config-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $configurationDirectory | Out-Null
$logDirectory = Join-Path (
    Split-Path -Parent $output
) ("lacuna-v09-sandbox-logs-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $logDirectory | Out-Null
$config = Join-Path $configurationDirectory 'lacuna-v09.wsb'
$document = [System.Xml.XmlDocument]::new()
$configuration = $document.CreateElement('Configuration')
$document.AppendChild($configuration) | Out-Null
$networking = $document.CreateElement('Networking')
$networking.InnerText = 'Disable'
$configuration.AppendChild($networking) | Out-Null
$mappedFolders = $document.CreateElement('MappedFolders')
$configuration.AppendChild($mappedFolders) | Out-Null
foreach ($mapping in @(
        @{ Host = $repositoryRoot; Guest = 'C:\Lacuna\repo'; ReadOnly = 'true' },
        @{ Host = $output; Guest = $guestOutput; ReadOnly = 'false' },
        @{ Host = $logDirectory; Guest = 'C:\Lacuna\log'; ReadOnly = 'false' },
        @{ Host = $pythonHome; Guest = 'C:\Lacuna\python'; ReadOnly = 'true' }
    )) {
    $mappedFolder = $document.CreateElement('MappedFolder')
    foreach ($entry in @(
            @{ Name = 'HostFolder'; Value = $mapping.Host },
            @{ Name = 'SandboxFolder'; Value = $mapping.Guest },
            @{ Name = 'ReadOnly'; Value = $mapping.ReadOnly }
        )) {
        $element = $document.CreateElement($entry.Name)
        $element.InnerText = $entry.Value
        $mappedFolder.AppendChild($element) | Out-Null
    }
    $mappedFolders.AppendChild($mappedFolder) | Out-Null
}
$logonCommand = $document.CreateElement('LogonCommand')
$command = $document.CreateElement('Command')
$command.InnerText = (
    'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe ' +
    '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ' +
    $guestBootstrapper
)
$logonCommand.AppendChild($command) | Out-Null
$configuration.AppendChild($logonCommand) | Out-Null
$document.Save($config)

$bootstrapResultPath = Join-Path $logDirectory 'bootstrap-result.json'
$bootstrapLogPath = Join-Path $logDirectory 'bootstrap.log'
$hostCheckPath = Join-Path $output 'host-check.json'
$hostCheckStdoutPath = Join-Path $output 'host-check.stdout.tmp'
$hostCheckStderrPath = Join-Path $output 'host-check.stderr.txt'
$checker = Join-Path $PSScriptRoot 'check_sandbox_output.py'
$sandboxProcess = $null
$remoteSessionProcess = $null
$harnessCompleted = $false
$closed = $false
$timedOut = $false
$validationState = 'incomplete'
$failure = $null

function Get-OwnedRemoteSessionProcess {
    param([int]$ProcessId = 0)

    Get-CimInstance Win32_Process |
        Where-Object {
            $_.Name -eq 'WindowsSandboxRemoteSession.exe' -and
            $_.CommandLine -and
            $_.CommandLine.IndexOf(
                $config,
                [System.StringComparison]::OrdinalIgnoreCase
            ) -ge 0 -and
            ($ProcessId -eq 0 -or $_.ProcessId -eq $ProcessId)
        } |
        Select-Object -First 1
}

try {
    $sandboxProcess = Start-Process `
        -FilePath $sandboxExecutable `
        -ArgumentList ('"{0}"' -f $config) `
        -PassThru
    $launchStarted = Get-Date
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $startupDeadline = $launchStarted.AddSeconds([Math]::Min(90, $TimeoutSeconds))
    while (
        -not (Test-Path -LiteralPath $bootstrapResultPath -PathType Leaf) -and
        (Get-Date) -lt $deadline
    ) {
        if ($null -eq $remoteSessionProcess) {
            $remoteSessionProcess = Get-OwnedRemoteSessionProcess
            if (
                $null -eq $remoteSessionProcess -and
                $sandboxProcess.HasExited -and
                (Get-Date) -ge $startupDeadline
            ) {
                break
            }
        } elseif ($null -eq (Get-OwnedRemoteSessionProcess $remoteSessionProcess.ProcessId)) {
            break
        }
        Start-Sleep -Seconds 2
    }
    $timedOut = (
        -not (Test-Path -LiteralPath $bootstrapResultPath -PathType Leaf) -and
        (Get-Date) -ge $deadline
    )
    if (Test-Path -LiteralPath $bootstrapResultPath -PathType Leaf) {
        Start-Sleep -Seconds 1
    }
} catch {
    $failure = $_
} finally {
    if ($null -eq $remoteSessionProcess) {
        $remoteSessionProcess = Get-OwnedRemoteSessionProcess
    }
    if ($null -ne $remoteSessionProcess) {
        $ownedProcess = Get-OwnedRemoteSessionProcess $remoteSessionProcess.ProcessId
        if ($null -ne $ownedProcess) {
            Stop-Process -Id $ownedProcess.ProcessId -Force -ErrorAction SilentlyContinue
            Wait-Process -Id $remoteSessionProcess.ProcessId -Timeout 30 -ErrorAction SilentlyContinue
        }
        $closeDeadline = (Get-Date).AddSeconds(30)
        do {
            $ownedProcess = Get-OwnedRemoteSessionProcess $remoteSessionProcess.ProcessId
            if ($null -eq $ownedProcess) {
                $closed = $true
                break
            }
            Start-Sleep -Milliseconds 500
        } while ((Get-Date) -lt $closeDeadline)
    }
    if ($null -ne $sandboxProcess -and -not $sandboxProcess.HasExited) {
        Stop-Process -Id $sandboxProcess.Id -Force -ErrorAction SilentlyContinue
        [void]$sandboxProcess.WaitForExit(30000)
    }
    Start-Sleep -Milliseconds 500
    if ($null -eq $remoteSessionProcess -and $null -ne $sandboxProcess -and $sandboxProcess.HasExited) {
        $closed = $null -eq (Get-Process -Id $sandboxProcess.Id -ErrorAction SilentlyContinue)
    }

    try {
        $checkerArguments = @(
            '-B',
            ('"{0}"' -f $checker),
            '--output-dir',
            ('"{0}"' -f $output),
            '--evidence-dir',
            ('"{0}"' -f $logDirectory),
            '--require-guest-result'
        )
        if ($timedOut) {
            $checkerArguments += '--timed-out'
        }
        $checkerProcess = Start-Process `
            -FilePath $pythonExecutable `
            -ArgumentList $checkerArguments `
            -WorkingDirectory $repositoryRoot `
            -NoNewWindow `
            -Wait `
            -PassThru `
            -RedirectStandardOutput $hostCheckStdoutPath `
            -RedirectStandardError $hostCheckStderrPath
        $hostCheckText = [System.IO.File]::ReadAllText(
            $hostCheckStdoutPath,
            [System.Text.Encoding]::UTF8
        )
        [System.IO.File]::WriteAllText(
            $hostCheckPath,
            $hostCheckText,
            [System.Text.UTF8Encoding]::new($false)
        )
        $hostCheck = $hostCheckText | ConvertFrom-Json
        $validationState = [string]$hostCheck.state
        if ($validationState -eq 'passed' -and -not $closed) {
            $validationState = 'remote_session_close_failed'
        }
        $harnessCompleted = (
            $checkerProcess.ExitCode -eq 0 -and
            $validationState -eq 'passed' -and
            $closed
        )
    } catch {
        $validationState = 'host_validation_failed'
        if ($null -eq $failure) {
            $failure = $_
        }
    }

    $launcherId = if ($null -ne $sandboxProcess) { $sandboxProcess.Id } else { 0 }
    $sessionId = if ($null -ne $remoteSessionProcess) { $remoteSessionProcess.ProcessId } else { 0 }
    [System.IO.File]::WriteAllText(
        (Join-Path $output 'sandbox-close.txt'),
        "LAUNCHER_PID=$launcherId`nREMOTE_SESSION_PID=$sessionId`nVALIDATION_STATE=$validationState`nHARNESS_COMPLETED=$harnessCompleted`nREMOTE_SESSION_EXITED=$closed`n",
        [System.Text.Encoding]::ASCII
    )
}

if ($null -ne $failure) {
    throw $failure
}
if (-not $harnessCompleted) {
    switch ($validationState) {
        'timed_out' {
            throw "Windows Sandbox guest validation timed out after $TimeoutSeconds seconds."
        }
        'missing_result' {
            throw 'Windows Sandbox session ended without a bootstrap result.'
        }
        'malformed_result' {
            throw 'Windows Sandbox returned a malformed or inconsistent result.'
        }
        'bootstrap_failed' {
            throw 'Windows Sandbox guest bootstrapper failed; inspect bootstrap-result.json and bootstrap.log.'
        }
        'harness_failed' {
            throw 'Windows Sandbox analyzer harness failed; inspect harness stderr and check.json.'
        }
        'remote_session_close_failed' {
            throw 'Windows Sandbox remote session did not exit after closure.'
        }
        'host_validation_failed' {
            throw 'Host-side evidence validation failed; inspect host-check.stderr.txt.'
        }
        default {
            throw "Windows Sandbox guest validation is incomplete (state '$validationState')."
        }
    }
}
Write-Output "Windows Sandbox guest validation passed: $($hostCheck.pytest_summary)"
