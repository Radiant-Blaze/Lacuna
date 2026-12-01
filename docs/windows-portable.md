# Lacuna portable Windows distribution

Lacuna provides a one-folder Windows distribution for investigators who cannot
or do not need to install Python. The package is offline, read-only with respect
to evidence bundles, and does not require elevated execution for normal report
generation.

## Extract

Extract `Lacuna-0.4.0.dev0-win-x64.zip` to a local directory outside the
evidence bundle. Do not extract into a writable, shared, or system directory
as an alternate-install assumption. The portable application directory must be
named `Lacuna`.

Verify extraction integrity before use:

```powershell
.\Lacuna\Verify-LacunaRelease.ps1 -ReleaseDirectory .\Lacuna
```

The standalone executable is:

```text
.\Lacuna\Lacuna.exe
```

## Common commands

Display help:

```powershell
.\Lacuna\Lacuna.exe --help
```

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

Exit code `0` indicates success, `1` indicates an application or verification
failure, and `2` indicates invalid input or command usage.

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

The portable release contains `release-manifest.json` and `SHA256SUMS.txt`.
The detached archive checksum is in `Lacuna-0.4.0.dev0-win-x64.zip.sha256`.
The verifier rejects traversal, duplicate paths, reparse points, unexpected
files, size mismatch, and SHA-256 mismatch.
