# Lacuna portable Windows distribution

Lacuna provides a one-folder Windows x64 distribution for investigators who
do not want to install Python. The package is offline, read-only with respect
to evidence bundles, and does not require elevation for ordinary analysis.

## Portable use

## Extract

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
  --output C:\case-output `
  --format json,md,html `
  --now 2026-11-30T12:00:00Z
```

The CLI uses exit code `0` for success, `2` for usage errors, `3` for invalid
bundles, and `4` for internal or collection errors. `analyze --fail-on` can
return `10` when findings meet the selected threshold. `lacuna.cmd` returns
the executable's exit code unchanged.

## Limitations

- This distribution targets Windows x64 and was validated on Windows 11.
- Windows 10 and non-English Windows UI compatibility are not established.
- The executable is unsigned. Verify the package checksums before use.
- Lacuna makes no network calls and does not execute bundle content.
- Report paths and evidence paths may contain Unicode or spaces.
- Reports can contain hostnames, usernames, SIDs, paths, and short evidence
  excerpts. Handle generated reports as sensitive case data.
- The package does not provide automatic redaction or legal-admissibility
  guarantees.

## Integrity

The `release` directory contains the `Lacuna` one-folder application and the
`Lacuna-1.0.0-win-x64.zip` archive with detached `.sha256` sidecar. The
application contains `release-manifest.json` and `SHA256SUMS.txt`. Verify an
extracted portable folder with:

```powershell
& ".\Lacuna\Verify-LacunaRelease.ps1" -ReleaseDirectory ".\Lacuna"
```

The detached archive checksum can be checked with `Get-FileHash` and compared
to the `.sha256` file. The verifier rejects traversal, duplicate paths,
reparse points, unexpected files, size mismatch, and SHA-256 mismatch.

## Build

On Windows with `uv`, run the repository build script. It builds with the
locked PyInstaller packaging group and can use cached packages offline:

```powershell
.scripts\release\build_windows.ps1 -Offline
```

The output is written to ignored `dist\v1.0.0\windows\release-x64` build
work and the distributable is assembled in `release\`. The build refuses to
overwrite existing output. Remove/relocate a previous output yourself before
rebuilding.

## Known limitations

- The distribution targets Windows x64. Recorded host validation is Windows
  11; no Windows 10 host or non-English UI compatibility claim is made.
- The executable is unsigned and cross-build byte reproducibility is not
  established.
- Collection requires Windows PowerShell 5.1 and is subject to channel
  permissions and host configuration.
- Reports may contain sensitive host/user/path information and are not
  automatically redacted.
- No Windows Sandbox test is part of this delivery.

The verifier rejects traversal, duplicate paths, reparse points, unexpected
files, size mismatch, and SHA-256 mismatch.
