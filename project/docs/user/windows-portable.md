# Lacuna portable Windows distribution

Lacuna provides a one-folder Windows x64 distribution for investigators who
do not want to install Python. The package is offline, read-only with respect
to evidence bundles, and does not require elevation for ordinary analysis.

## Portable use

Extract `Lacuna-1.0.0-win-x64.zip` to a local directory outside the
evidence bundle. Do not extract into a writable, shared, or system directory
as an alternate-install assumption. The portable application directory must be
named `Lacuna`.

Verify extraction integrity before use:

```powershell
.\Lacuna\Verify-LacunaRelease.ps1 -ReleaseDirectory .\Lacuna
```

The executable is `Lacuna.exe`; `lacuna.cmd` forwards arguments and the
application exit code. From the extracted folder, run:

```text
.\Lacuna\Lacuna.exe
```

## Common commands

Display help:

```powershell
.\Lacuna\Lacuna.exe --help
```

The portable `lacuna.cmd` can also be added to PATH by adding the containing
`Lacuna` directory. To install it for the current Windows user, use the
included installer instead.

## Install for the current user

Extract the ZIP, then in PowerShell run the installer from the extracted
`Lacuna` directory:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
& ".\Lacuna\install.ps1"
```

The installer verifies the release manifest and hashes, copies the complete
one-folder application to
`$env:LOCALAPPDATA\Programs\Lacuna`, and adds that directory to the current
user's PATH. It refuses to overwrite an existing target. Open a new PowerShell
or CMD window, then use `lacuna version` from any working directory. Paths
with spaces are supported.

Remove the user installation with:

```powershell
& "$env:LOCALAPPDATA\Programs\Lacuna\uninstall.ps1"
```

This removes the Lacuna user PATH entry and the verified Lacuna installation
directory. No administrator privilege is required.

Verify a bundle:

```powershell
.\Lacuna\Lacuna.exe verify C:\cases\synthetic-bundle
```

Generate JSON, Markdown, and HTML reports:

```powershell
.\Lacuna\Lacuna.exe analyze C:\cases\synthetic-bundle `
  --out C:\case-output `
  --format json,md,html `
  --now 2026-11-30T12:00:00Z
```

The CLI uses exit code `0` for success, `2` for usage errors, `3` for invalid
bundles, and `4` for internal or collection errors. `analyze --fail-on` can
return `10` when findings meet the selected threshold. `lacuna.cmd` returns
the executable's exit code unchanged.

## Integrity

The `release` directory contains the `Lacuna` one-folder application and the
`Lacuna-1.0.0-win-x64.zip` archive with detached `.sha256` sidecar. The
application contains `release-manifest.json` and `SHA256SUMS.txt`. Verify an
extracted portable folder with:

```powershell
& ".\release\Lacuna\Verify-LacunaRelease.ps1" `
  -ReleaseDirectory ".\release\Lacuna"
```

The detached archive checksum can be checked with `Get-FileHash` and compared
to the `.sha256` file. The verifier rejects traversal, duplicate paths,
reparse points, unexpected files, size mismatch, and SHA-256 mismatch.

## Build

On Windows with `uv`, run the repository build script. It builds with the
locked PyInstaller packaging group and can use cached packages offline:

```powershell
.\scripts\release\build_windows.ps1 -Offline `
  -OutputRoot 'dist\v1.0.0\windows\refactor-validation' `
  -ReleaseRoot '.cache\release-refactor-validation'
```

The one-folder build work is written under ignored `dist\`; the portable
folder, archive, and detached checksum are assembled in the selected staging
release root. The committed canonical release is under `release\`. The build
refuses to overwrite either output; choose fresh, empty paths for another build.

## Recorded validation

Validation was performed on Windows 11 x64 build 26300. The packaged app was
built offline with Python 3.13.17 and PyInstaller 6.22.3. The actual
`Lacuna.exe` and `lacuna.cmd` were extracted to a temporary path containing
spaces and run from a different working directory. Recorded checks include
version/help, invalid-command exit code 2, clean bundle verification (10/10
sources), deterministic JSON/Markdown/HTML analysis with fixed `--now`, and a
collector dry-run that left its output path absent. User-level installation
and removal were exercised from paths with spaces in both PowerShell and CMD;
the user's original PATH was restored. The package was run from outside the
repository with a system-only `PATH` and no Python entry; the bundled runtime
provided the CLI. (The PATH-isolation check result is recorded in this delivery
report.)

Automated project validation: 247 passed, 3 skipped; the skips are symlink/
reparse tests blocked by Windows privilege (WinError 1314). Ruff lint passed,
Ruff format check reported 139 files formatted, and Mypy passed on 61 source
files. Focused packaging/installer checks recorded 11 passed and 1 skipped
(the same symlink privilege limit). No Sandbox validation was run.

## Known limitations

- The distribution targets Windows x64. Recorded host validation is Windows
  11 build 26300; no Windows 10 host or non-English UI compatibility claim is
  made.
- The executable is unsigned and cross-build byte reproducibility is not
  established.
- Collection requires Windows PowerShell 5.1 and is subject to channel
  permissions and host configuration.
- Reports may contain sensitive host/user/path information and are not
  automatically redacted.
- No Windows Sandbox test is part of this delivery.
