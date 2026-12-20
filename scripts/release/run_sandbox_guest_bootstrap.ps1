#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$HarnessPath = 'C:\Lacuna\repo\scripts\release\run_sandbox_analyzer_tests.ps1',
    [string]$OutputDirectory = 'C:\Lacuna\out',
    [string]$EvidenceDirectory = 'C:\Lacuna\log',
    [string]$PythonPath = 'C:\Lacuna\python\python.exe',
    [string]$WorkingDirectory = 'C:\Lacuna\repo',
    [string]$PowerShellExecutablePath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0
$startedAt = [DateTimeOffset]::UtcNow.ToString('o')
$stage = 'initialize'
$status = 'bootstrap_failed'
$bootstrapExitCode = 10
$harnessExitCode = $null
$resolvedHarnessPath = $HarnessPath
$resolvedOutputDirectory = $OutputDirectory
$resolvedEvidenceDirectory = $EvidenceDirectory
$resolvedWorkingDirectory = $WorkingDirectory
$resolvedPythonPath = $PythonPath
$resolvedPowerShellPath = $PowerShellExecutablePath
$exceptionDetails = $null
$processOutput = $null
$guestIdentity = $null
$osDetails = $null
$logPath = $null
$resultPath = $null
$stdoutPath = $null
$stderrPath = $null
$utf8WithoutBom = [System.Text.UTF8Encoding]::new($false)

function Resolve-AbsolutePath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$BasePath
    )

    if ([System.IO.Path]::IsPathRooted($Path)) {
        return [System.IO.Path]::GetFullPath($Path)
    }

    return [System.IO.Path]::GetFullPath((Join-Path $BasePath $Path))
}

function Write-BootstrapLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Level,
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    if ($logPath) {
        $line = '{0} [{1}] stage={2} {3}{4}' -f `
            [DateTimeOffset]::UtcNow.ToString('o'),
            $Level,
            $stage,
            $Message,
            [Environment]::NewLine
        [System.IO.File]::AppendAllText($logPath, $line, $utf8WithoutBom)
    }
}

function ConvertTo-QuotedProcessArgument {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Value
    )

    if ($Value.Contains('"')) {
        throw 'A process argument contains an unsupported quote character.'
    }

    return '"' + $Value + '"'
}

try {
    $stage = 'prepare_evidence_directory'
    $resolvedEvidenceDirectory = Resolve-AbsolutePath $EvidenceDirectory $PSScriptRoot
    if (-not (Test-Path -LiteralPath $resolvedEvidenceDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $resolvedEvidenceDirectory -Force | Out-Null
    }
    $logPath = Join-Path $resolvedEvidenceDirectory 'bootstrap.log'
    $resultPath = Join-Path $resolvedEvidenceDirectory 'bootstrap-result.json'
    $stdoutPath = Join-Path $resolvedEvidenceDirectory 'harness.stdout.txt'
    $stderrPath = Join-Path $resolvedEvidenceDirectory 'harness.stderr.txt'
    if (Test-Path -LiteralPath $resultPath) {
        throw "Refusing to overwrite existing bootstrap result: $resultPath"
    }
    Write-BootstrapLog 'INFO' "bootstrap_started utc=$startedAt"

    $stage = 'validate_runtime'
    if (
        $PSVersionTable.PSEdition -ne 'Desktop' -or
        $PSVersionTable.PSVersion.Major -ne 5 -or
        $PSVersionTable.PSVersion.Minor -ne 1
    ) {
        throw "Windows PowerShell 5.1 is required; found $($PSVersionTable.PSVersion)."
    }

    if ([string]::IsNullOrWhiteSpace($resolvedPowerShellPath)) {
        $systemRoot = if ($env:SystemRoot) { $env:SystemRoot } else { $env:windir }
        $resolvedPowerShellPath = Join-Path `
            $systemRoot `
            'System32\WindowsPowerShell\v1.0\powershell.exe'
    }
    $resolvedPowerShellPath = Resolve-AbsolutePath $resolvedPowerShellPath $PSScriptRoot
    if (-not (Test-Path -LiteralPath $resolvedPowerShellPath -PathType Leaf)) {
        throw "Windows PowerShell executable not found: $resolvedPowerShellPath"
    }

    $stage = 'resolve_working_directory'
    Write-BootstrapLog 'INFO' 'resolving_working_directory'
    $resolvedWorkingDirectory = Resolve-AbsolutePath $WorkingDirectory $PSScriptRoot
    if (-not (Test-Path -LiteralPath $resolvedWorkingDirectory -PathType Container)) {
        throw "Working directory not found: $resolvedWorkingDirectory"
    }

    $stage = 'validate_harness'
    Write-BootstrapLog 'INFO' 'validating_harness'
    $resolvedHarnessPath = Resolve-AbsolutePath $HarnessPath $resolvedWorkingDirectory
    if (-not (Test-Path -LiteralPath $resolvedHarnessPath -PathType Leaf)) {
        throw "Harness script is missing or is not a file: $resolvedHarnessPath"
    }

    $stage = 'prepare_harness_output'
    Write-BootstrapLog 'INFO' 'preparing_harness_output'
    $resolvedOutputDirectory = Resolve-AbsolutePath $OutputDirectory $resolvedWorkingDirectory
    if (-not (Test-Path -LiteralPath $resolvedOutputDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $resolvedOutputDirectory -Force | Out-Null
    }

    $stage = 'validate_python'
    Write-BootstrapLog 'INFO' 'validating_python'
    if (-not [string]::IsNullOrWhiteSpace($PythonPath)) {
        $resolvedPythonPath = Resolve-AbsolutePath $PythonPath $resolvedWorkingDirectory
        if (-not (Test-Path -LiteralPath $resolvedPythonPath -PathType Leaf)) {
            throw "Python executable not found: $resolvedPythonPath"
        }
    } else {
        $resolvedPythonPath = ''
    }

    $stage = 'collect_guest_identity'
    Write-BootstrapLog 'INFO' 'collecting_guest_identity'
    $osVersion = Get-ItemProperty `
        -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' `
        -ErrorAction Stop
    $osDetails = [ordered]@{
        product_name    = [string]$osVersion.ProductName
        display_version = [string]$osVersion.DisplayVersion
        build           = [string]$osVersion.CurrentBuild
        revision        = [string]$osVersion.UBR
        version         = [System.Environment]::OSVersion.VersionString
    }
    $guestIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    Write-BootstrapLog 'INFO' (
        'runtime_validated powershell_version={0} powershell_executable={1} identity={2} os={3}' -f `
            $PSVersionTable.PSVersion.ToString(),
        $resolvedPowerShellPath,
        $guestIdentity,
        ($osDetails | ConvertTo-Json -Compress)
    )
    Write-BootstrapLog 'INFO' "harness_resolved path=$resolvedHarnessPath working_directory=$resolvedWorkingDirectory"

    $stage = 'launch_harness'
    $arguments = @(
        '-NoLogo',
        '-NoProfile',
        '-NonInteractive',
        '-ExecutionPolicy',
        'Bypass',
        '-File',
        (ConvertTo-QuotedProcessArgument $resolvedHarnessPath),
        '-OutputDirectory',
        (ConvertTo-QuotedProcessArgument $resolvedOutputDirectory)
    )
    if ($resolvedPythonPath) {
        $arguments += @(
            '-PythonPath',
            (ConvertTo-QuotedProcessArgument $resolvedPythonPath)
        )
    }
    Write-BootstrapLog 'INFO' 'harness_process_starting'
    $harnessProcess = Start-Process `
        -FilePath $resolvedPowerShellPath `
        -ArgumentList $arguments `
        -WorkingDirectory $resolvedWorkingDirectory `
        -NoNewWindow `
        -Wait `
        -PassThru `
        -RedirectStandardOutput $stdoutPath `
        -RedirectStandardError $stderrPath
    $harnessExitCode = [int]$harnessProcess.ExitCode
    $processOutput = [ordered]@{
        stdout_path = $stdoutPath
        stderr_path = $stderrPath
    }
    $stage = 'harness_completed'
    if ($harnessExitCode -eq 0) {
        $status = 'passed'
        $bootstrapExitCode = 0
        Write-BootstrapLog 'INFO' 'harness_process_completed exit_code=0'
    } else {
        $status = 'harness_failed'
        $bootstrapExitCode = $harnessExitCode
        $stderrText = ''
        if (Test-Path -LiteralPath $stderrPath -PathType Leaf) {
            $stderrText = [System.IO.File]::ReadAllText($stderrPath)
            if ($stderrText.Length -gt 8192) {
                $stderrText = $stderrText.Substring($stderrText.Length - 8192)
            }
        }
        $exceptionDetails = [ordered]@{
            kind                  = 'harness_process_failure'
            message               = "Harness process exited with code $harnessExitCode."
            script_path           = $resolvedHarnessPath
            powershell_executable = $resolvedPowerShellPath
            stage                 = $stage
            stack_trace           = $stderrText
        }
        Write-BootstrapLog 'ERROR' (
            'harness_process_failed exit_code={0} stderr_path={1}' -f `
                $harnessExitCode,
            $stderrPath
        )
    }
} catch {
    $status = 'bootstrap_failed'
    $bootstrapExitCode = 10
    $exceptionScriptPath = if ($stage -in @('validate_harness', 'launch_harness')) {
        $resolvedHarnessPath
    } else {
        $_.InvocationInfo.ScriptName
    }
    $exceptionDetails = [ordered]@{
        kind                  = 'bootstrap_exception'
        message               = $_.Exception.Message
        script_path           = $exceptionScriptPath
        powershell_executable = $resolvedPowerShellPath
        stage                 = $stage
        stack_trace           = $_.ScriptStackTrace
    }
    try {
        Write-BootstrapLog 'ERROR' (
            'bootstrap_exception message={0} script_path={1} stack_trace={2}' -f `
                $exceptionDetails.message,
            $exceptionDetails.script_path,
            $exceptionDetails.stack_trace
        )
    } catch {
        [Console]::Error.WriteLine(
            'Bootstrap logging failed while handling an error: ' + $_.Exception.Message
        )
    }
}

$completedAt = [DateTimeOffset]::UtcNow.ToString('o')
$result = [ordered]@{
    schema_version              = 1
    status                      = $status
    completed                   = $true
    started_at                  = $startedAt
    completed_at                = $completedAt
    stage                       = $stage
    powershell_version          = $PSVersionTable.PSVersion.ToString()
    powershell_executable       = $PSHOME + '\powershell.exe'
    powershell_edition          = [string]$PSVersionTable.PSEdition
    guest_identity              = $guestIdentity
    operating_system            = $osDetails
    harness_path                = $resolvedHarnessPath
    working_directory           = $resolvedWorkingDirectory
    output_directory            = $resolvedOutputDirectory
    python_path                 = $resolvedPythonPath
    harness_exit_code           = $harnessExitCode
    bootstrapper_exit_code      = $bootstrapExitCode
    stdout_path                 = if ($processOutput) { $processOutput.stdout_path } else { $stdoutPath }
    stderr_path                 = if ($processOutput) { $processOutput.stderr_path } else { $stderrPath }
    exception                   = $exceptionDetails
}
try {
    if (-not $result.guest_identity -or -not $result.operating_system) {
        $osValue = Get-ItemProperty `
            -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' `
            -ErrorAction Stop
        $result.guest_identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        $result.operating_system = [ordered]@{
            product_name    = [string]$osValue.ProductName
            display_version = [string]$osValue.DisplayVersion
            build           = [string]$osValue.CurrentBuild
            revision        = [string]$osValue.UBR
            version         = [System.Environment]::OSVersion.VersionString
        }
    }
} catch {
    if (-not $exceptionDetails) {
        $status = 'bootstrap_failed'
        $bootstrapExitCode = 10
        $result.status = $status
        $result.bootstrapper_exit_code = $bootstrapExitCode
        $result.exception = [ordered]@{
            kind        = 'evidence_collection_failure'
            message     = $_.Exception.Message
            script_path = $MyInvocation.MyCommand.Path
            stage       = 'collect_guest_identity'
            stack_trace = $_.ScriptStackTrace
        }
    }
}

try {
    if (-not $logPath -or -not $resultPath) {
        throw 'Evidence paths could not be initialized; no result can be written.'
    }
    $result.stage = $stage
    $stage = 'write_result'
    $result.completed_at = [DateTimeOffset]::UtcNow.ToString('o')
    $result.bootstrapper_exit_code = $bootstrapExitCode
    $result.status = $status
    Write-BootstrapLog 'INFO' "bootstrap_result_committing status=$status exit_code=$bootstrapExitCode"
    Write-BootstrapLog 'INFO' "bootstrap_completed status=$status exit_code=$bootstrapExitCode"
    $temporaryResultPath = $resultPath + '.tmp'
    $resultJson = ConvertTo-Json -InputObject $result -Depth 8
    [System.IO.File]::WriteAllText($temporaryResultPath, $resultJson, $utf8WithoutBom)
    [System.IO.File]::Move($temporaryResultPath, $resultPath)
} catch {
    [Console]::Error.WriteLine(
        'Bootstrap result could not be committed: ' + $_.Exception.Message
    )
    $bootstrapExitCode = 10
}

exit $bootstrapExitCode
