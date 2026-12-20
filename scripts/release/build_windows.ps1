#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputRoot = 'dist\v1.0.0\windows\release-x64',
    [string]$ReleaseRoot = 'release',
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$distRoot = [System.IO.Path]::GetFullPath((Join-Path $repoRoot 'dist')).TrimEnd('\')
if ([System.IO.Path]::IsPathRooted($OutputRoot)) {
    $output = [System.IO.Path]::GetFullPath($OutputRoot)
} else {
    $output = [System.IO.Path]::GetFullPath((Join-Path $repoRoot $OutputRoot))
$releaseRootPath = [System.IO.Path]::GetFullPath((Join-Path $repoRoot $ReleaseRoot))
$releasePrefix = $repoRoot.TrimEnd('\') + [System.IO.Path]::DirectorySeparatorChar
if (-not $releaseRootPath.StartsWith($releasePrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'ReleaseRoot must be a directory below the repository root.'
}
if (
    $releaseRootPath.StartsWith($output.TrimEnd('\') + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase) -or
    $output.StartsWith($releaseRootPath.TrimEnd('\') + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)
) {
    throw 'ReleaseRoot and OutputRoot must not contain one another.'
}
}
$distPrefix = $distRoot + [System.IO.Path]::DirectorySeparatorChar
if (-not $output.StartsWith($distPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw 'OutputRoot must be a new directory below the repository dist directory.'
}
$git = Get-Command git -ErrorAction SilentlyContinue
if (-not $git) {
    throw 'Git is required to record release source provenance.'
}
$sourceRevision = & $git.Source -C $repoRoot rev-parse --verify HEAD
if ($LASTEXITCODE -ne 0 -or $sourceRevision.Trim() -notmatch '^[0-9a-fA-F]{40,64}$') {
    throw 'A valid Git commit is required to build a Windows release.'
}
$sourceStatus = & $git.Source -C $repoRoot status --porcelain=v1 --untracked-files=all
if ($LASTEXITCODE -ne 0) {
    throw 'Could not inspect the source worktree before release build.'
}
if ($sourceStatus) {
    throw 'Official Windows release builds require a clean Git worktree.'
}
$sourceEpoch = & $git.Source -C $repoRoot show -s --format=%ct HEAD
if ($LASTEXITCODE -ne 0 -or $sourceEpoch.Trim() -notmatch '^\d+$') {
    throw 'Could not obtain the source commit timestamp for a reproducible build.'
}
if (-not (Test-Path -LiteralPath $distRoot)) {
    New-Item -ItemType Directory -Path $distRoot | Out-Null
}
$distAttributes = [System.IO.File]::GetAttributes($distRoot)
if (-not ($distAttributes -band [System.IO.FileAttributes]::Directory)) {
    throw 'The dist path must be a directory.'
}
if ($distAttributes -band [System.IO.FileAttributes]::ReparsePoint) {
    throw 'The dist directory must not be a reparse point.'
}
$currentPath = $distRoot
foreach ($part in $output.Substring($distPrefix.Length).Split('\')) {
    $currentPath = Join-Path $currentPath $part
    if (Test-Path -LiteralPath $currentPath) {
        $item = Get-Item -LiteralPath $currentPath -Force
        if (-not $item.PSIsContainer) {
            throw 'OutputRoot must have only directories as parent paths.'
        }
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw 'OutputRoot and its parents must not contain reparse points.'
        }
    }
}
if (Test-Path -LiteralPath $output) {
    if (@(Get-ChildItem -LiteralPath $output -Force).Count -gt 0) {
        throw 'OutputRoot must be empty; existing output will not be overwritten.'
    }
} else {
    New-Item -ItemType Directory -Path $output -Force | Out-Null
}
if (Test-Path -LiteralPath $releaseRootPath) {
    if (@(Get-ChildItem -LiteralPath $releaseRootPath -Force).Count -gt 0) {
        throw 'ReleaseRoot must be empty; existing release output will not be overwritten.'
    }
} else {
    New-Item -ItemType Directory -Path $releaseRootPath -Force | Out-Null
}

$python = Get-Command uv -ErrorAction SilentlyContinue
if (-not $python) {
    throw 'uv is required to build the Windows distribution.'
}
$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) "lacuna-build-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $temporaryRoot | Out-Null
$oldEnvironment = @{
    UV_PROJECT_ENVIRONMENT = $env:UV_PROJECT_ENVIRONMENT
    UV_OFFLINE = $env:UV_OFFLINE
    PYINSTALLER_CONFIG_DIR = $env:PYINSTALLER_CONFIG_DIR
    SOURCE_DATE_EPOCH = $env:SOURCE_DATE_EPOCH
    PYTHONHASHSEED = $env:PYTHONHASHSEED
    LACUNA_BUILD_COMMAND = $env:LACUNA_BUILD_COMMAND
}

try {
    $env:UV_PROJECT_ENVIRONMENT = Join-Path $temporaryRoot 'venv'
    $env:PYINSTALLER_CONFIG_DIR = Join-Path $temporaryRoot 'pyinstaller-config'
    $env:SOURCE_DATE_EPOCH = $sourceEpoch.Trim()
    $env:PYTHONHASHSEED = '0'
    $offlineOption = if ($Offline) { ' -Offline' } else { '' }
    $env:LACUNA_BUILD_COMMAND = "scripts/release/build_windows.ps1$offlineOption -OutputRoot <dist> -ReleaseRoot <release-staging>"
    if ($Offline) { $env:UV_OFFLINE = '1' } else { Remove-Item Env:UV_OFFLINE -ErrorAction SilentlyContinue }

    Push-Location $repoRoot
    try {
        $syncArgs = @(
            'sync', '--python', '3.13', '--no-python-downloads',
            '--locked', '--group', 'packaging'
        )
        if ($Offline) { $syncArgs += '--offline' }
        & uv @syncArgs
        if ($LASTEXITCODE -ne 0) {
            throw "uv sync failed with exit code $LASTEXITCODE."
        }

        $workPath = Join-Path $temporaryRoot 'pyinstaller-work'
        $specPath = Join-Path $repoRoot 'packaging\windows\lacuna.spec'
        $buildArgs = @(
            'run', '--no-sync', 'python', '-m', 'PyInstaller',
            '--noconfirm', '--clean',
            '--distpath', $output,
            '--workpath', $workPath,
            $specPath
        )
        & uv @buildArgs
        if ($LASTEXITCODE -ne 0) {
            throw "PyInstaller failed with exit code $LASTEXITCODE."
        }

        $appDirectory = Join-Path $output 'Lacuna'
        Copy-Item -LiteralPath (Join-Path $repoRoot 'LICENSE') -Destination $appDirectory
        Copy-Item -LiteralPath (Join-Path $repoRoot 'project\docs\user\windows-portable.md') `
            -Destination (Join-Path $appDirectory 'README.md')
        Copy-Item -LiteralPath (Join-Path $repoRoot 'scripts\release\Verify-LacunaRelease.ps1') `
            -Destination $appDirectory
        Copy-Item -LiteralPath (Join-Path $repoRoot 'packaging\windows\lacuna.cmd') `
            -Destination $appDirectory
        Copy-Item -LiteralPath (Join-Path $repoRoot 'packaging\windows\install.ps1') `
            -Destination $appDirectory
        Copy-Item -LiteralPath (Join-Path $repoRoot 'packaging\windows\uninstall.ps1') `
            -Destination $appDirectory

        $pyinstallerVersion = & uv run --no-sync python -c `
            "from importlib.metadata import version; print(version('pyinstaller'))"
        if ($LASTEXITCODE -ne 0) {
            throw "Could not read the pinned PyInstaller version (exit code $LASTEXITCODE)."
        }
        & uv run --no-sync python scripts\release\windows_release.py create `
            --release-dir $appDirectory --pyinstaller-version $pyinstallerVersion.Trim() `
            --build-command $env:LACUNA_BUILD_COMMAND
        if ($LASTEXITCODE -ne 0) {
            throw "Release manifest creation failed with exit code $LASTEXITCODE."
        }

        & uv run --no-sync python scripts\release\windows_release.py archive `
            --release-dir $appDirectory --output (Join-Path $releaseRootPath 'Lacuna-1.0.0-win-x64.zip')
        if ($LASTEXITCODE -ne 0) {
            throw "Distribution archive creation failed with exit code $LASTEXITCODE."
        }

        $expectedRootItems = @('Lacuna')
        $actualRootItems = @(Get-ChildItem -LiteralPath $output -Force | ForEach-Object Name)
        if (
            $actualRootItems.Count -ne $expectedRootItems.Count -or
            @($actualRootItems | Where-Object { $_ -notin $expectedRootItems }).Count -gt 0
        ) {
            throw 'Unexpected files found in the release output directory.'
        }
        Copy-Item -LiteralPath $appDirectory -Destination $releaseRootPath -Recurse
        $expectedReleaseItems = @(
            'Lacuna',
            'Lacuna-1.0.0-win-x64.zip',
            'Lacuna-1.0.0-win-x64.zip.sha256'
        )
        $actualReleaseItems = @(Get-ChildItem -LiteralPath $releaseRootPath -Force | ForEach-Object Name)
        if (
            $actualReleaseItems.Count -ne $expectedReleaseItems.Count -or
            @($actualReleaseItems | Where-Object { $_ -notin $expectedReleaseItems }).Count -gt 0
        ) {
            throw 'Unexpected files found in the release directory.'
        }
        Write-Output "Windows release built under $output."
    } finally {
        Pop-Location
    }
} finally {
    foreach ($name in $oldEnvironment.Keys) {
        $value = $oldEnvironment[$name]
        if ($null -eq $value) {
            Remove-Item "Env:$name" -ErrorAction SilentlyContinue
        } else {
            Set-Item "Env:$name" $value
        }
    }
    $tempPrefix = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath()).TrimEnd('\') + '\'
    if (
        $temporaryRoot.StartsWith($tempPrefix, [System.StringComparison]::OrdinalIgnoreCase) -and
        (Test-Path -LiteralPath $temporaryRoot)
    ) {
        Remove-Item -LiteralPath $temporaryRoot -Force -Recurse
    }
}
