# Lacuna Read-Only Collector

`LacunaCollect.ps1` is a PowerShell 5.1 collector for creating a verifiable Lacuna
bundle. It exports selected event channels, audit policy, channel state, a host
snapshot, and Prefetch metadata. Default event channels include Security, System,
Sysmon, Windows PowerShell, PowerShell Core, Windows Defender, and Task Scheduler
Operational logs. The Task Scheduler channel may be absent or disabled and is
recorded as missing rather than treated as an empty log.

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

Event exports default to at most 200,000 records per channel. The collector
queries one additional event to detect truncation, writes no more than the
configured limit, and records `record_count`, `max_events_per_channel`, and
`collection_truncated` in each event source's manifest metadata. A truncated
channel is still exported, but Lacuna marks it degraded and reports
LAC-EV-015. Query failures are recorded as missing sources rather than as empty
or complete logs.

Task Scheduler records use the same event window and per-channel limit as other
EVTX XML sources. They may contain task names, executable paths, and account
identifiers; handle bundles and reports as sensitive case data.

A filtered no-match triggers a one-event unfiltered access probe. Unexpected
access errors, or an empty probe despite a nonzero/unknown channel record count,
are recorded as collection failures rather than successful empty exports.
