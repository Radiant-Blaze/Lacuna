# Collector scope audit

**Status:** Audit complete; source-selection change not authorized  
**Branch / HEAD:** `work/v1-evolution` / `17eeb8f574e46346401388314a0f627747c118fe`  
**Date:** 2026-12-01  
**Audited revision:** Current working-tree files; the collector and CLI files are modified and uncommitted

## Executive finding

`--channels` is an event-export selector, not a complete collection-scope
selector. An explicit channel list limits the per-channel EVTX export loop,
but the collector still:

- enumerates channel state for the requested channels plus seven hard-coded
  channels;
- runs `auditpol.exe`;
- writes channel-state and host snapshot sources;
- reads host, service, Defender, and PowerShell policy registry metadata; and
- enumerates Prefetch file metadata.

The CLI dry-run prints the selected event channels but does not disclose these
additional operations. There is no metadata selector or strict minimal mode.
Source-level isolation is technically feasible because the collectors are
separate script blocks, but implementing it would change collection options
and manifest behavior. No such change was made; owner approval is required
after review of this design.

## Call path

1. `src/lacuna/cli.py` defines `collect --out --start --end [--channels]
   [--max-events-per-channel] [--dry-run]`, then dispatches to
   `src/lacuna/cli_commands/collect.py::_collect`.
2. `_collect` parses the UTC window. If `--channels` is absent, it selects
   Security, System, Sysmon Operational, Windows PowerShell Operational,
   PowerShell Core Operational, Defender Operational, and Task Scheduler
   Operational. If supplied, it splits the comma-separated value.
3. `_collect` passes those channels and the cap to
   `src/lacuna/collect.py::run_collect`.
4. `run_collect` checks Windows, arguments, and PowerShell availability, then
   invokes `collector/LacunaCollect.ps1` with `-OutputDir`, `-StartTime`,
   `-EndTime`, `-Channels`, and `-MaxEventsPerChannel`; `-DryRun` is forwarded
   when requested.
5. In `LacunaCollect.ps1`, `-DryRun` exits before collection. Otherwise, the
   selected-channel event loop runs, then the audit-policy, channel-state,
   host snapshot, registry policy, and Prefetch blocks run without consulting
   `-Channels`. Finally, the script writes `manifest.json`.

The CLI/wrapper call path and PowerShell parameter declarations are in
`src/lacuna/cli.py`, `src/lacuna/cli_commands/collect.py`,
`src/lacuna/collect.py`, and `collector/LacunaCollect.ps1`.

## Selection options and actual effect

| Option | Current effect | Does not control |
|---|---|---|
| `--out` / `-OutputDir` | Chooses the output directory. The collector checks for reparse points and refuses an existing `manifest.json`. | Which sources are collected. It does not refuse every pre-existing non-empty output directory. |
| `--start`, `--end` / `-StartTime`, `-EndTime` | Bounds the filtered EVTX event query. | Audit policy, channel-state, host, registry, service, Defender, or Prefetch reads. |
| `--channels` / `-Channels` | Selects EVTX channels in the event-export loop. Absent option means the seven defaults; a non-empty explicit value replaces that export list. | It does not suppress channel-state enumeration for the hard-coded seven plus selected names, or any non-EVTX collector. At the CLI layer, `--channels ""` is falsy and silently selects all seven defaults; whitespace/comma-only input instead reaches empty-selection validation. |
| `--max-events-per-channel` / `-MaxEventsPerChannel` | Limits each filtered event export; PowerShell requests limit + 1 for truncation detection and writes at most the configured limit. | It does not cap other source data or bytes per event. |
| `--dry-run` / `-DryRun` | Prints output path, window, selected channels, and a generic planned file list, then exits without source queries or writes. | It does not show the actual auxiliary collectors that normal mode will invoke. |

No current option selects metadata sources, disables all metadata, or provides
a Task Scheduler-only profile.

## Collection action inventory

| Collection action and operation | Trigger | Output | System information accessed | Side effects and selection control | Failure behavior |
|---|---|---|---|---|---|
| Event-channel lookup: `Get-WinEvent -ListLog $channel` in the requested-channel loop | Unconditional for each selected event channel in non-dry-run mode | No direct file; can add a `collection.missing` entry | Channel existence, enabled state, record count | Read-only. Respects `--channels` for this first lookup. | Empty result becomes `channel_not_found`; permission failures become `access_denied`. The call supplies default `channel_not_found`, so other unrecognized errors can also fall through to that reason rather than `collection_error`. |
| Bounded event export: `Get-WinEvent -FilterHashtable` with `LogName`, `StartTime`, `EndTime`, `-Oldest`, and `-MaxEvents` = limit + 1 | For each requested channel that passed the list/enabled check | `sources/<source-id>.xml`; manifest source hash, size, record count, configured cap, and truncation flag | Event records from the selected channel and time range | Read-only; respects channel selection, time range, and count cap. No byte-per-event cap is configured here. | Export failures are recorded as `access_denied` or `collection_error`; failed partial XML is deleted inside the output directory. |
| Empty-window readability probe: `Get-WinEvent -LogName $ChannelName -MaxEvents 1 -Oldest` without the requested time filter | Only when filtered export throws `NoMatchingEventsFound` | No event file content from the probe; its result affects whether the time window is treated as empty or inaccessible | May read one oldest event outside the requested time window, in memory | Read-only, but not time-window-bounded. It does not write the probed record. | Permission/other probe failures propagate to the event export catch; ambiguous state becomes `collection_error`. |
| Audit policy: `auditpol.exe /get /category:* /r` | Always in normal mode | `sources/auditpol.csv`, or an `auditpol` entry in `collection.missing` | System audit-policy configuration | Read-only. No selection option controls it. | Nonzero 5/1314 maps to `access_denied`; other failures map to `collection_error`. |
| Channel-state inventory: `Get-WinEvent -ListLog` | Always in normal mode; enumerates the union of requested names and seven hard-coded names, deduplicated case-insensitively | `sources/channels.json`; includes log name, enabled state, mode, maximum size, record count, last-write time, and log file path | Metadata for requested and non-requested event channels | Read-only. `--channels` adds names but does not remove the fixed seven. | Per-channel catch is empty; a failed non-selected inventory lookup is silently omitted and does not add a missing-state record. |
| Elevation and OS snapshot: `WindowsIdentity.GetCurrent().IsInRole(...)` and `Get-CimInstance Win32_OperatingSystem` | Always in normal mode | `sources/host.json`; elevation flag and computer name, OS name/version/build, architecture, and timezone | Current token and OS properties | Read-only. No selection option controls it. | CIM uses `SilentlyContinue`; null OS data produces a partial/empty host object without a corresponding missing-source reason. |
| Service snapshot: `Get-Service` for `EventLog`, `Sysmon64`, and `WinDefend` | Always in normal mode | `services` array in `sources/host.json` | Service state and start mode for those three named services | Read-only. No selection option controls it. | Per-service catch is empty; unavailable/error service records are omitted without a missing reason. |
| Defender status: `Get-MpComputerStatus` | Always in normal mode | Defender availability, real-time protection, and antivirus status in `sources/host.json` | Defender status properties | Read-only. No selection option controls it. | Catch leaves `available=false` and status fields null; it does not distinguish unavailable from a query failure. |
| PowerShell policy registry reads: six `Get-ItemProperty` calls under `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell` and `...\Microsoft\PowerShellCore` | Always in normal mode | Script-block logging, module logging, and transcription values in `sources/host.json` | Six policy values, each mapped to boolean or null | Read-only. No selection option controls it. | `Get-DwordSetting` catches errors and returns null; missing policy and read failure are indistinguishable. |
| Prefetch listing: `Get-ChildItem $env:SystemRoot\Prefetch -Filter "*.pf" -File` | Always in normal mode | `sources/prefetch.json`; names, paths, sizes, and created/modified/accessed timestamps, not file contents | Prefetch directory listing and file metadata | Read-only. No selection option controls it. | Failure adds a `prefetch` missing entry, classified as `access_denied` or `collection_error`. |
| Amcache/SRUM/USN indicators | No query is performed | `host.json` contains fixed `present=false` placeholders | No Amcache, SRUM, or USN contents are read by this script | No side effect. | Not applicable; placeholder is not evidence that these sources were checked. |
| Hash and output serialization: `Get-FileHash`, `Get-Item`, `WriteAllText`, XML writer, `Move-Item` | For successful sources and final manifest generation | Source metadata, source files, JSON files, `manifest.json.tmp`, final `manifest.json` | Reads hashes/sizes of output files already collected | Writes are directed to the selected output directory; manifest temp is moved within that directory. Does not control source selection. | Some writer/hash failures can terminate before a complete manifest is produced; manifest command list is fixed and is not a precise per-action execution trace. |

No service, registry, or event-log configuration mutation appears in the
audited collector. The only filesystem enumeration is Prefetch; other
filesystem operations are output-path checks and writes. The script does not
read Amcache/SRUM/USN or Prefetch file contents.

## Manifest and failure-accuracy findings

- Successful output files receive entries with SHA-256 and size. Missing
  selected event channels and audit-policy/Prefetch failures can be represented
  in `collection.missing`.
- The collector refuses an existing manifest and reparse-point output paths,
  but it does not require the output directory or its `sources/` directory to
  be empty. Pre-existing unrelated files may remain beside the generated
  manifest and will not be represented in `manifest.sources`. A safe smoke
  test must use a fresh, owner-designated directory and validate exact
  inventory.
- Channel-state inventory failures for non-selected channels are caught and
  omitted. Host, service, Defender, and registry read failures can be
  represented as empty, false, or null fields instead of explicit failures.
- `collection.commands` is a fixed list that includes auditpol and both
  `Get-WinEvent` command names even when a channel lookup prevents event export.
  It describes intended command families, not an accurate executed-operation
  audit trail.
- `bundle_id`, `created_utc`, and per-source `collected_utc` vary between runs.
  Byte-identical collector bundles are therefore not expected. Deterministic
  comparison should normalize those generated fields and compare stable
  manifests and source hashes.
- The unfiltered no-match probe can read one event outside the requested
  interval; it is not exported, but should be considered in a strict
  time-boundary design.

## Scope-control design evaluation

1. **Explicit source selection:** Recommended. Add an opt-in source-family
   selector for event logs, audit policy, channel state, host snapshot, and
   Prefetch listing. Omitted selector must preserve current behavior exactly.
   `--channels` remains a sub-selector for event-log sources only.
2. **Explicit metadata selection:** The source-family selector should include
   the metadata collectors rather than silently tying them to event channels.
   Dry-run output must enumerate every selected source family and operation.
3. **Strict minimal collection:** A strict set selecting only event logs plus
   `--channels Microsoft-Windows-TaskScheduler/Operational` is the smallest
   general mechanism for V06. It must not invoke unselected collectors and
   must not silently fall back to `all`.
4. **V06-specific profile:** Not recommended as the first choice; it duplicates
   selection policy and risks a special-case execution path. Reuse the
   general source-family selector for the V06 profile.
5. **Compatibility:** Keep the existing default source set and existing
   `--channels` semantics unchanged. Do not change bundle schema or
   `collection.missing` semantics without owner review. The manifest should
   identify selected sources and only list commands actually run. How to
   represent intentional non-selection without falsely reporting a source
   failure requires a contract decision; an additive manifest selection field
   would need explicit schema approval.
6. **Failure behavior:** Distinguish channel absence, disabled state, access
   denial, and collection error. Generic `Get-WinEvent -ListLog` errors must
   not default to `channel_not_found`. Unselected sources must not be listed as
   failed. A no-match probe must remain within the approved time/scope policy
   or be omitted when it is not needed.
7. **Empty selection:** Distinguish an omitted `--channels` from an explicitly
   empty value. An explicit empty selection must fail before collection rather
   than silently expanding to the legacy default list.

The proposed design is not implemented. Required approvals are: selection
option names/default semantics, manifest representation, behavior for omitted
metadata, and source-family privacy boundaries. No new CLI flag or schema
change was made. A new CLI option and any `run_collect` signature change both
require explicit owner approval under the repository contract.

## Preservation

No collector, CLI, test, or supervisor-owned status file was changed for this
audit. The deleted `collector/tests/smoke.ps1` was not restored. The distinct
`project/tests/collector/smoke.ps1` was inspected but not run; it exports
`Application`, invokes normal collection, and only checks for a manifest, so
it does not establish V06 scope isolation or hash correctness.
