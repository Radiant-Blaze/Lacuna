# A4 — Read-Only PowerShell Collector and Wrapper

**Wave:** W1 (after G0; independent of A1/A2)
**Gate:** G1 (with A1/A2; supervisor-run)
**Owns:** `collector/**`, `src/lacuna/collect.py`, collector tests.
**Must not:** analyze evidence, render reports, or modify the host.

---

## 1. Read first

1. `AGENTS.md`
2. `docs/04-bundle-format.md` (manifest, source schemas, collector mapping)
3. `docs/06-cli-ux.md` §7 (`collect` UX)
4. `docs/07-testing.md` §10
5. `docs/08-security.md` §4.9
6. `docs/02-domain.md` §4 (facts the collector must enable)
7. `agents/A0-bootstrap.md`, `STATE.md`

G0 must be `PASS`.

---

## 2. Objective

Produce a read-only Windows collector that creates a verifiable bundle:

- exports selected event channels as EVTX XML,
- captures audit policy, channel state, host/services/Defender/PowerShell
  configuration, and Prefetch file metadata,
- records missing channels and access failures explicitly,
- writes a SHA-256 manifest last,
- never modifies the host or writes outside the output directory,
- supports a no-write dry run.

---

## 3. Ownership

```text
collector/LacunaCollect.ps1
collector/README.md
collector/tests/smoke.ps1
src/lacuna/collect.py
tests/collector/**
reports/A4.md
```

Do not edit `cli.py` (A3 wires `run_collect`), `model/**`, `ingest/**`,
`analyze/**`, `report/**`, `docs/**`, or `STATE.md` except your report.

---

## 4. Interface exposed to A3

`src/lacuna/collect.py`:

```python
def run_collect(
    *,
    out_dir: Path,
    start: datetime,
    end: datetime,
    channels: tuple[str, ...],
    max_events_per_channel: int,
    dry_run: bool,
) -> int: ...
```

- Windows only; otherwise print a clear error and return `2`.
- Validate `start < end`, positive max, non-empty channels, no control
  characters/newlines in channel names, output path.
- Locate the script:
  - development: repository `collector/LacunaCollect.ps1`;
  - wheel: `importlib.resources.files("lacuna").joinpath(
    "collector/LacunaCollect.ps1")` (A6 adds the force-include).
- Invoke `powershell.exe` with an **argument list**, no shell:
  `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File <script>
  -OutputDir <path> -StartTime <iso> -EndTime <iso> -Channels <csv>
  -MaxEventsPerChannel <n> [-DryRun]`.
- `-ExecutionPolicy Bypass` applies only to this child process; never change the
  machine policy.
- Inherit stdout/stderr so the analyst sees progress; return the child's exit
  code (`0` success/partial, `4` total failure).
- Missing PowerShell/script → return `4` with a clear message.
- Do not use `shell=True`, `Invoke-Expression`, or string concatenation for
  paths/channels.

---

## 5. Collector script

### 5.1 Parameters

```powershell
#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputDir,
    [Parameter(Mandatory = $true)][string]$StartTime,
    [Parameter(Mandatory = $true)][string]$EndTime,
    [string]$Channels = "Security,System,Microsoft-Windows-Sysmon/Operational,Microsoft-Windows-PowerShell/Operational,PowerShellCore/Operational,Microsoft-Windows-Windows Defender/Operational",
    [int]$MaxEventsPerChannel = 200000,
    [switch]$DryRun
)
```

- Parse `StartTime`/`EndTime` with `[datetimeoffset]::Parse(..., InvariantCulture,
  AssumeUniversal)`; convert to UTC; require start < end.
- Split `Channels` on `,`, trim, drop empty, dedupe case-insensitively.
- Reject control characters/newlines and absurd lengths.
- Resolve `OutputDir`; if it has a `manifest.json`, refuse (no overwrite).
- In dry-run: print the plan and exit 0; create nothing.

### 5.2 Read-only rules

Forbidden anywhere in the script:

- `Clear-EventLog`, `Remove-EventLog`, `wevtutil cl`, `Set-Service`,
  `Stop-Service`, `Restart-Service`, `Set-ItemProperty`, `New-ItemProperty`,
  `Remove-ItemProperty`, `reg add`, `reg delete`, `Remove-Item` on host paths,
  `Invoke-Expression`, `Start-Process` on collected data, `Invoke-WebRequest`,
  `curl`, `wget`, `Set-MpPreference`, `auditpol /set`.
- No execution of any path, command line, script, or URL from evidence.
- No credential/LSASS/memory access.
- Writes only under the resolved `OutputDir`.

The only writes allowed:

- `OutputDir` creation,
- files under `OutputDir/sources/`,
- `OutputDir/manifest.json`,
- no other paths.

### 5.3 Output layout and manifest

```text
<OutputDir>/
  manifest.json
  sources/
    evtx-security.xml
    evtx-system.xml
    evtx-sysmon.xml
    evtx-powershell.xml
    evtx-powershell-core.xml
    evtx-defender.xml
    auditpol.csv
    channels.json
    host.json
    prefetch.json
    registry.reg            # optional
```

Source IDs and kinds:

| ID | Kind | Channel/artifact |
|---|---|---|
| `evtx-security` | `evtx_xml` | Security |
| `evtx-system` | `evtx_xml` | System |
| `evtx-sysmon` | `evtx_xml` | Microsoft-Windows-Sysmon/Operational |
| `evtx-powershell` | `evtx_xml` | Microsoft-Windows-PowerShell/Operational |
| `evtx-powershell-core` | `evtx_xml` | PowerShellCore/Operational |
| `evtx-defender` | `evtx_xml` | Microsoft-Windows-Windows Defender/Operational |
| `auditpol` | `auditpol_csv` | audit policy |
| `channels` | `channels_json` | channel state |
| `host` | `host_json` | host snapshot |
| `prefetch` | `file_listing_json` | Prefetch metadata |
| `registry` | `reg_text` | targeted exports (optional) |

For arbitrary `-Channels` values, derive a safe source ID/file name from a slug
(lowercase, non-alphanumerics to `-`, max 40 chars) and keep the original
channel in `channel`.

Manifest fields:

- `schema: lacuna.bundle/1`, `bundle_id` (GUID), `created_utc`, `tool`
  (`lacuna-collector`, `0.1.0`), `host` (name/os/build/arch/timezone),
  `window` (UTC), `collection` (`elevated`, `commands`, `missing`, `notes`),
  `sources`.
- Source entry: `id`, `kind`, `path` (POSIX), `sha256`, `size`, `origin`,
  `collected_utc`, `channel`, `metadata` (`record_count` for events). Manifest
  paths use `/` separators only; convert Windows `\` when building the string.
  The parser rejects backslashes and absolute paths.
- Hash after closing each file, lowercase hex via `Get-FileHash`.
- Write manifest last, atomically if practical (write `manifest.json.tmp`, then
  move).
- Extra files are not allowed; do not write a log inside the bundle. Print
  progress to the console and put a short summary in `collection.notes`.

### 5.4 Host snapshot

`host.json` schema `lacuna.host/1`:

- `collected_utc`, `elevated`,
- `host`: name, os_name, os_version, build, architecture, timezone,
- `services`: EventLog, Sysmon*, WinDefend with state/start_mode,
- `defender`: availability and real-time/antivirus status if
  `Get-MpComputerStatus` exists; otherwise `available: false` and nulls,
- `powershell`: winps/core script block/module/transcription from both registry
  roots (Windows PowerShell and PowerShellCore),
- `artifacts`: Prefetch presence/count, Amcache presence/size, SRUM
  presence/size, USN journal query (optional),
- no environment variables, usernames, or credentials.

Use `Get-CimInstance Win32_OperatingSystem`, `Get-Service`, and registry reads.
Catch access errors per section; use nulls, not invented values.

### 5.5 Channels JSON

`channels.json` schema `lacuna.channels/1`:

- Use `Get-WinEvent -ListLog <name>` (or `-ListLog *` filtered) for selected
  channels plus Security/System/Sysmon/PowerShell/Defender.
- Fields: `log_name`, `is_enabled`, `log_mode`, `maximum_size_bytes`,
  `record_count`, `last_write_utc`, `file_path`.
- Nulls where the API returns null; no guessing.
- Duplicate names: one entry.

### 5.6 Audit policy

- Run `auditpol.exe /get /category:* /r` directly (`& auditpol.exe ...`), capture
  stdout, write UTF-8 no BOM to `sources/auditpol.csv`.
- Do not set audit policy. Do not invoke through `cmd /c` with user data.
- If the command fails, record a missing entry `auditpol` with
  `collection_error`; do not fabricate rows.
- Write the raw six-column output; the parser handles locale/header.

### 5.7 Prefetch listing

- `Get-ChildItem -LiteralPath "$env:SystemRoot\Prefetch" -Filter *.pf -File`
  (catch access denied).
- Write `prefetch.json` schema `lacuna.file_listing/1`, `artifact: prefetch`,
  `root`, `collected_utc`, `files` with name/path/size/created/modified/accessed
  UTC.
- Empty directory → `files: []` + source present.
- Access denied → missing entry `prefetch` with `access_denied`; no source.

### 5.8 Event export

For each channel:

1. Check existence/enabled state; skip with a missing entry if not found/disabled
   (reason `channel_not_found`/`channel_disabled`).
2. `Get-WinEvent -FilterHashtable @{LogName=$channel; StartTime=$startUtc;
   EndTime=$endUtc} -Oldest -MaxEvents $max -ErrorAction Stop` (handle
   `NoMatchingEventsFound` as zero events, not failure).
3. Write `<Events>` with `XmlWriter` (UTF-8 no BOM), `WriteRaw($_.ToXml())` per
   event; count.
4. Empty result → write `<Events></Events>` and include the source with
   `record_count: 0` (presence is evidence).
5. Access denied/other error → missing entry with `access_denied`/
   `collection_error`; no source.
6. Use `source.channel` = original channel. `origin` = a short command
   description (no user paths).

Be careful with `$_.ToXml()` containing XML declarations? `ToXml()` returns an
`<Event>` fragment; `WriteRaw` is correct. Do not wrap in a second declaration.

### 5.9 Optional registry export

If implemented, export only:

- `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell`
- `HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels`

with `reg.exe export ... /y`, write `sources/registry.reg`, kind `reg_text`.
If it fails, record a missing entry `registry` with `access_denied`; do not fail
the bundle. If omitted, no source and no missing entry (optional).

---

## 6. Tests

`tests/collector/` (Python pytest, marker `windows`):

- Static guard: scan the PowerShell script for forbidden commands/patterns; fail
  with the line number if found.
- Dry-run: `run_collect(..., dry_run=True)` returns 0, creates no files.
- Smoke: call the script directly with `-Channels Application
  -MaxEventsPerChannel 20 -OutputDir <tmp>`; assert files exist; run
  `lacuna verify` on the result (or `load_bundle`) and assert `verified`.
- Manifest hashes: independently hash every listed source; assert equal.
- Refuse overwrite: create `manifest.json`; collector exits non-zero and does
  not modify existing files.
- Partial channel: request `Does-Not-Exist`; manifest records
  `channel_not_found`; a valid manifest is still written; exit 0.
- Containment: output path with `..` still writes only under the resolved path;
  no file outside.
- PowerShell 5.1 compatibility: no `??`, `?.`, ternary, `ForEach-Object
  -Parallel`, `ConvertFrom-Json -AsHashtable` if 5.1 lacks it.
- No elevation required for Application smoke; Security test is manual and must
  not be required in CI.

Skip on non-Windows with a clear reason. Do not commit collected real data.

---

## 7. Acceptance (G1 collector portion)

On Windows:

```bash
uv run pytest tests/collector -q
pwsh -NoProfile -File collector/tests/smoke.ps1   # or powershell.exe
uv run lacuna collect --out /tmp/lacuna-dry --start 2026-11-23T00:00:00Z \
  --end 2026-11-30T00:00:00Z --dry-run
uv run lacuna verify /tmp/lacuna-smoke
```

`/tmp` is illustrative; use a real temp path. The smoke bundle must verify.

Paste:

- dry-run output (no files created),
- smoke manifest source table,
- hash verification evidence,
- static guard output,
- any channels missing and why.

---

## 8. Pitfalls

- PowerShell `[datetime]` loses offsets; use `[datetimeoffset]` and UTC.
- `Get-WinEvent` without `-Oldest` may return newest events first; use `-Oldest`.
- `NoMatchingEventsFound` is not a channel failure.
- `ToXml()` fragments must not be XML-escaped; use `WriteRaw`.
- `auditpol` output encoding varies; write raw bytes/strings deterministically
  and let the parser handle BOM/locale.
- Channel names contain `/`; sanitize file names, preserve the channel in the
  manifest.
- `Get-FileHash` is unavailable on very old PowerShell? 5.1 has it.
- Do not use `Join-Path` with untrusted strings without validation.
- Do not write `manifest.json` until every source is closed and hashed.
- Do not use `Invoke-Expression` or `cmd /c` with user data.
- Do not run `wevtutil epl` (binary EVTX) in v0.1.
- Do not require admin for the smoke test; Security collection is manual.

---

## 9. Report and handoff

`reports/A4.md`:

- parameter/behavior table,
- file/source table with hashes,
- dry-run and smoke output,
- static guard result,
- missing-channel behavior,
- PowerShell version used,
- deviations/blockers,
- notes for A3 (wrapper interface) and A6 (wheel force-include path).

Commit on `agent/A4-collector`.

---

## 10. Launch prompt

```text
You are A4, the collector agent for Lacuna, an offline Windows DFIR evidence-trust
analyzer. Work in this repository on Windows.

Read, in order: AGENTS.md, docs/04-bundle-format.md, docs/06-cli-ux.md,
docs/07-testing.md, docs/08-security.md, docs/02-domain.md,
agents/A4-collector.md, reports/TEMPLATE.md, STATE.md. Confirm G0 is PASS.

You own only collector/**, src/lacuna/collect.py, tests/collector/**, and
reports/A4.md. Do not edit cli.py, model/**, ingest/**, analyze/**, report/**,
tests/fixtures/builders.py, docs/**, or STATE.md.

Implement a read-only PowerShell 5.1 collector and the run_collect wrapper. It
must export EVTX XML, auditpol CSV, channels/host/prefetch JSON (and optional
targeted .reg), hash every source, write manifest.json last, refuse overwrite,
support a no-write dry run, and never modify the host or write outside the output
directory. Run the G1 collector acceptance commands after your last edit. Write
reports/A4.md using reports/TEMPLATE.md with verbatim commands and real output.
Commit on branch agent/A4-collector. Do not mark the gate PASS.

If a schema or interface is missing, stop and report BLOCKED with the exact gap;
do not change another agent's contract or add destructive behavior.
```
