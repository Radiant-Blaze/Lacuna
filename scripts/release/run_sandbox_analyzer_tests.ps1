#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDirectory,
    [string]$PythonPath
)

$ErrorActionPreference = 'Stop'
$repositoryRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$python = if ([string]::IsNullOrWhiteSpace($PythonPath)) {
    Join-Path $repositoryRoot '.venv\Scripts\python.exe'
} else {
    [System.IO.Path]::GetFullPath($PythonPath)
}
$checker = Join-Path $PSScriptRoot 'check_sandbox_output.py'
$output = [System.IO.Path]::GetFullPath($OutputDirectory)

if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw "Python environment not found: $python"
}
if (-not (Test-Path -LiteralPath $checker -PathType Leaf)) {
    throw "Sandbox output checker not found: $checker"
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

$pytestOutput = Join-Path $output 'pytest.txt'
$stdoutPath = Join-Path $output 'pytest.stdout.tmp'
$stderrPath = Join-Path $output 'pytest.stderr.tmp'
$statusPath = Join-Path $output 'status.txt'
$checkPath = Join-Path $output 'check.json'
$checkerStatusPath = Join-Path $output 'checker-status.txt'
$bootstrapErrorPath = Join-Path $output 'bootstrap-error.txt'
$previousPythonPath = $env:PYTHONPATH
$previousNoBytecode = $env:PYTHONDONTWRITEBYTECODE
$exitCode = 99

try {
    $pythonPathEntries = @(
        (Join-Path $repositoryRoot 'src')
        (Join-Path $repositoryRoot 'project\tests')
        (Join-Path $repositoryRoot 'scripts\release')
    )
    if (-not [string]::IsNullOrWhiteSpace($PythonPath)) {
        $pythonPathEntries += Join-Path $repositoryRoot '.venv\Lib\site-packages'
    }
    $env:PYTHONPATH = $pythonPathEntries -join [System.IO.Path]::PathSeparator
    $env:PYTHONDONTWRITEBYTECODE = '1'

    $process = Start-Process `
        -FilePath $python `
        -ArgumentList @(
            '-B',
            '-m',
            'pytest',
            'project/tests/unit/analyze',
            '-q',
            '-p',
            'no:cacheprovider'
        ) `
        -WorkingDirectory $repositoryRoot `
        -NoNewWindow `
        -Wait `
        -PassThru `
        -RedirectStandardOutput $stdoutPath `
        -RedirectStandardError $stderrPath
    $exitCode = $process.ExitCode
} catch {
    $errorText = $_ | Out-String
    [System.IO.File]::WriteAllText(
        $bootstrapErrorPath,
        $errorText,
        [System.Text.Encoding]::UTF8
    )
} finally {
    if ($null -eq $previousPythonPath) {
        Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
    } else {
        $env:PYTHONPATH = $previousPythonPath
    }
    if ($null -eq $previousNoBytecode) {
        Remove-Item Env:PYTHONDONTWRITEBYTECODE -ErrorAction SilentlyContinue
    } else {
        $env:PYTHONDONTWRITEBYTECODE = $previousNoBytecode
    }
}

$outputSections = @()
foreach ($streamPath in @($stdoutPath, $stderrPath)) {
    if (Test-Path -LiteralPath $streamPath) {
        $text = [System.IO.File]::ReadAllText($streamPath, [System.Text.Encoding]::Default)
        if ($text) {
            $outputSections += $text.TrimEnd()
        }
        Remove-Item -LiteralPath $streamPath
    }
}
[System.IO.File]::WriteAllText(
    $pytestOutput,
    ($outputSections -join [Environment]::NewLine),
    [System.Text.Encoding]::UTF8
)
[System.IO.File]::WriteAllText(
    $statusPath,
    "EXIT_CODE=$exitCode`n",
    [System.Text.Encoding]::ASCII
)

$checkerOutput = & $python -B $checker --output-dir $output 2>&1
$checkerExitCode = $LASTEXITCODE
[System.IO.File]::WriteAllText(
    $checkPath,
    ($checkerOutput -join [Environment]::NewLine),
    [System.Text.Encoding]::UTF8
)
[System.IO.File]::WriteAllText(
    $checkerStatusPath,
    "CHECKER_EXIT_CODE=$checkerExitCode`n",
    [System.Text.Encoding]::ASCII
)

if ($exitCode -ne 0) {
    exit $exitCode
}
exit $checkerExitCode
