# Lacuna Read-Only Collector

`LacunaCollect.ps1` is a PowerShell 5.1 collector for creating a verifiable Lacuna
bundle. It exports selected event channels, audit policy, channel state, a host
snapshot, and Prefetch metadata.

Run through Lacuna:

```powershell
lacuna collect --out C:\cases\host-01 --start 2026-11-23T00:00:00Z --end 2026-11-30T00:00:00Z --dry-run
```

Or invoke the script directly:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\LacunaCollect.ps1 `
  -OutputDir C:\cases\host-01 `
  -StartTime 2026-11-23T00:00:00Z `
  -EndTime 2026-11-30T00:00:00Z
```

The script creates only `manifest.json` and files below `sources/`. It does not
change audit policy, event logs, services, registry values, or other host state.
