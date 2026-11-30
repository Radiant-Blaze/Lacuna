# 04 — Bundle Format and Source Schemas

**Status:** frozen for v0.1. `lacuna verify` and `lacuna ingest` implement this
document exactly. A bundle is untrusted input.

A **bundle** is a directory containing `manifest.json` and the listed source
files. v0.1 does not support zip, tar, encrypted, or remote bundles. The `.lacuna`
suffix is a naming convention for the directory; it is not parsed.

```text
case-2026-042/
  manifest.json
  sources/
    evtx-security.xml
    evtx-system.xml
    evtx-sysmon.xml
    evtx-powershell.xml
    evtx-powershell-core.xml
    auditpol.csv
    channels.json
    host.json
    prefetch.json
    registry.reg
```

Files not listed in `manifest.json` are ignored with an `unlisted_file` warning.
They are never parsed, hashed, or included in the report.

---

## 1. Manifest

`manifest.json` is UTF-8 JSON (BOM tolerated), maximum 1 MiB, object at the root.

### 1.1 Schema

```json
{
  "schema": "lacuna.bundle/1",
  "bundle_id": "01JQ8Z6K3M4N5P6Q7R8S9T0V1W",
  "created_utc": "2026-11-30T12:00:00Z",
  "tool": {
    "name": "lacuna-collector",
    "version": "0.1.0"
  },
  "host": {
    "name": "WS-01",
    "os_name": "Windows 11 Pro",
    "os_version": "10.0.22631",
    "build": "22631.4460",
    "architecture": "AMD64",
    "timezone": "Europe/Berlin"
  },
  "window": {
    "start_utc": "2026-11-23T00:00:00Z",
    "end_utc": "2026-11-30T00:00:00Z"
  },
  "collection": {
    "elevated": true,
    "commands": [
      "Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=...; EndTime=...}",
      "auditpol.exe /get /category:* /r"
    ],
    "missing": [
      {
        "source_id": "evtx-powershell-core",
        "kind": "evtx_xml",
        "channel": "PowerShellCore/Operational",
        "reason": "channel_not_found",
        "detail": "The channel does not exist on this build."
      }
    ],
    "notes": null
  },
  "sources": [
    {
      "id": "evtx-security",
      "kind": "evtx_xml",
      "path": "sources/evtx-security.xml",
      "sha256": "3f7a...64 hex...",
      "size": 1048576,
      "origin": "Get-WinEvent -LogName Security | ForEach-Object ToXml",
      "collected_utc": "2026-11-30T12:00:05Z",
      "channel": "Security",
      "metadata": {"record_count": 18422}
    }
  ]
}
```

### 1.2 Field rules

| Field | Required | Type | Rules |
|---|---|---|---|
| `schema` | yes | string | Exactly `lacuna.bundle/1`. Other versions are rejected. |
| `bundle_id` | yes | string | 1–128 chars, no control characters. Case-sensitive. |
| `created_utc` | yes | string | ISO 8601 UTC; normalized to UTC. |
| `tool` | yes | object | `name` and `version` strings; may be empty strings, not missing. |
| `host` | yes | object | Free-form provenance; `name`, `os_name`, `os_version`, `build`, `architecture`, `timezone` if known. Missing values are `null` or omitted. |
| `window` | no | object | `start_utc` and `end_utc`, both ISO UTC, `start < end`. If absent, analysis infers and warns. |
| `collection` | no | object | `elevated` bool/null, `commands` array of strings, `missing` array, `notes` string/null. |
| `sources` | yes | array | May be empty; analysis reports the absence. Each entry follows §1.3. |

### 1.3 Source entry

| Field | Required | Type | Rules |
|---|---|---|---|
| `id` | yes | string | `^[a-z0-9][a-z0-9._-]{0,63}$`, unique. |
| `kind` | yes | string | One of the seven kinds in §2. Unknown kinds are a bundle error. |
| `path` | yes | string | POSIX relative path under the bundle root. No absolute path, `..`, backslash, drive letter, NUL/control, trailing dot/space, reserved Windows name, or symlink. |
| `sha256` | yes | string | 64 hex chars; case-insensitive input, normalized lowercase. |
| `size` | yes | integer | ≥ 0; must equal the file size. |
| `origin` | yes | string | Human-readable command/tool that produced the file. Max 4,096 chars. |
| `collected_utc` | yes | string | ISO 8601 UTC. |
| `channel` | no | string/null | Windows channel name for event sources. |
| `metadata` | no | object | Free-form; `record_count` (int) is recognized for event sources. |

### 1.4 Missing-source entry

Used when a collector could not produce a source. It is evidence of a collection
gap, not an error in the manifest.

| Field | Required | Type | Rules |
|---|---|---|---|
| `source_id` | no | string | Expected source id. |
| `kind` | no | string | Expected kind. |
| `channel` | no | string | Channel name if applicable. |
| `reason` | yes | string | `channel_not_found`, `channel_disabled`, `access_denied`, `collection_error`, `not_requested`, `unsupported`. |
| `detail` | no | string | Human-readable context; max 1,024 chars; escaped in reports. |

### 1.5 Validation order

1. Read bytes; enforce manifest size limit.
2. Parse JSON; reject duplicate keys (custom object hook), NaN/Infinity, and
   trailing data.
3. Validate schema, required fields, types, ranges.
4. Validate source IDs (pattern, uniqueness, case-sensitive).
5. Validate paths (syntax, normalization, case-insensitive collision, symlink,
   containment) **without reading the file**.
6. Enforce per-source and total size limits.
7. Verify file existence, size, SHA-256.
8. Return `LoadedBundle`; on any issue, fail closed unless `--allow-unverified`.

Path validation details:

- Resolve the bundle root with `Path.resolve(strict=True)` and require a
  directory.
- Join the relative path, resolve, and require the result to be within the root.
- Reject if the source path or any parent component is a symlink/reparse point.
- Reject if the resolved path differs from the lexical join except for
  case-insensitive normalization on Windows (document the actual path in the
  report).
- Reject reserved device names and ADS (`:` in a component).
- Casefold each path; reject duplicates.

### 1.6 Manifest hash

`manifest_sha256` is the SHA-256 of the raw `manifest.json` bytes. It is included
in the report so another analyst can confirm they analyzed the same manifest.
It is **not** a signature. v0.1 does not sign bundles; see `docs/11-risks.md`.

---

## 2. Source kinds

Seven kinds are supported. Each parser must be independent and must degrade to a
warning plus an `LAC-EV-013` finding, never abort the other sources.

| Kind | File | Purpose | Parser priority |
|---|---|---|---|
| `evtx_xml` | XML | Event log exports | 10 |
| `auditpol_csv` | CSV | Audit policy snapshot | 20 |
| `channels_json` | JSON | Channel state snapshot | 20 |
| `host_json` | JSON | Host/services/Defender/PowerShell/artifact presence | 30 |
| `file_listing_json` | JSON | Prefetch file metadata | 10 |
| `reg_text` | `.reg` text | Targeted registry exports | 20 |
| `jsonl_events` | JSONL | Normalized events for fixtures/interop | 10 |

**Priority** resolves conflicting facts from multiple sources. Higher wins. A
conflict is recorded and reported; it does not silently overwrite. Derived facts
priority is 100.

### 2.1 Canonical source IDs

Analysis expectations use canonical IDs for the source roles below. A bundle
that wants to participate in expectation findings must use them exactly. Other
source IDs are allowed but do not satisfy a canonical-role expectation.

| ID | Kind | Role |
|---|---|---|
| `evtx-security` | `evtx_xml` | Security channel |
| `evtx-system` | `evtx_xml` | System channel |
| `evtx-sysmon` | `evtx_xml` | Sysmon/Operational |
| `evtx-powershell` | `evtx_xml` | Microsoft-Windows-PowerShell/Operational |
| `evtx-powershell-core` | `evtx_xml` | PowerShellCore/Operational |
| `evtx-defender` | `evtx_xml` | Windows Defender/Operational |
| `auditpol` | `auditpol_csv` | Audit policy snapshot |
| `channels` | `channels_json` | Channel state |
| `host` | `host_json` | Host snapshot |
| `prefetch` | `file_listing_json` | Prefetch metadata |
| `registry` | `reg_text` | Targeted registry export |

The collector writes these IDs. Hand-built bundles should follow the same
convention; `lacuna verify` accepts other IDs, but the analysis report will mark
canonical-role expectations `indeterminate`.

---

## 3. `evtx_xml`

### 3.1 Encoding and shape

- UTF-8 (optional BOM) or UTF-16LE (BOM required).
- Root element `<Events>`, zero or more `<Event>` children in Microsoft event
  XML form.
- The parser also accepts a file whose first element is `<Event>` by treating the
  stream as a sequence of events (wrapped internally); collectors should write
  the `<Events>` root.
- No DTD, entities, XInclude, or external references. `defusedxml` enforces this.
- Maximum nesting 128, maximum events per file as configured.

```xml
<?xml version="1.0" encoding="utf-8"?>
<Events>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <Provider Name="Microsoft-Windows-Security-Auditing"
                Guid="{54849625-5478-4994-A5BA-3E3B0328C30D}" />
      <EventID>4688</EventID>
      <Version>2</Version>
      <Level>0</Level>
      <Task>13312</Task>
      <Opcode>0</Opcode>
      <Keywords>0x8020000000000000</Keywords>
      <TimeCreated SystemTime="2026-11-29T10:15:30.1234567Z" />
      <EventRecordID>2814</EventRecordID>
      <Correlation />
      <Execution ProcessID="4" ThreadID="400" />
      <Channel>Security</Channel>
      <Computer>WS-01</Computer>
      <Security />
    </System>
    <EventData>
      <Data Name="SubjectUserName">WS-01$</Data>
      <Data Name="NewProcessId">0x2bc</Data>
      <Data Name="NewProcessName">C:\Windows\System32\rundll32.exe</Data>
      <Data Name="CommandLine">rundll32.exe example.dll,Entry</Data>
      <Data Name="TargetUserName">analyst</Data>
      <Data Name="ParentProcessName">C:\Windows\explorer.exe</Data>
    </EventData>
  </Event>
</Events>
```

### 3.2 Extraction

- `timestamp_utc`: `System/TimeCreated@SystemTime`. Required. Missing/invalid →
  skip event + warning. Accept up to 7 fractional digits; truncate to 6 for
  Python, keep the raw string.
- `event_code`: `System/EventID` text, integer. Missing → `None` (event kept).
- `record_id`: `System/EventRecordID`, integer. Missing → `None`.
- `record_uid`: `event_record_id:<id>` if present; otherwise
  `ordinal:<1-based index>`.
- `event_uid`: `sha256(f"{source_id}\x1f{record_uid}").hexdigest()[:16]`.
- `channel`: `System/Channel` text; fallback to manifest `channel`.
- `provider`: `System/Provider@Name`.
- `computer`: `System/Computer`.
- `user_sid`: `System/Security@UserID` if present.
- `user_name`: first non-empty of `EventData/Data[@Name='TargetUserName']`,
  `SubjectUserName`, `User`, or `UserData/SubjectUserName`.
- `fields`: every `EventData/Data` with a `Name`; flatten `UserData` descendants
  by local name. Keys preserve the XML name; values are text or `""`. Limit
  field count/length; ignore extras with a warning.
- `raw_ref`: `xml:Event[{ordinal}]` (or `xml:Event[{ordinal}] record={id}` in
  debug output).
- `parse_confidence`: `1.0` if event code and time parsed; `0.6` if code missing;
  event skipped if time missing.

Namespaces are stripped to local names. Values are stripped of surrounding
whitespace, not internal whitespace. Never include the full message text; only
fields.

### 3.3 Ordering

Events are sorted after parsing by `(timestamp_utc, source_id, record_uid)`.
Record IDs are not assumed monotonic; a non-monotonic stream is noted in the
source assessment but does not produce a finding in v0.1.

---

## 4. `auditpol_csv`

### 4.1 Encoding and shape

Raw output of:

```bat
auditpol.exe /get /category:* /r
```

- UTF-8 with/without BOM, or UTF-16LE with BOM.
- CSV, optional header. Six columns by position:
  `Machine Name, Policy Target, Subcategory, Subcategory GUID, Inclusion Setting,
  Exclusion Setting`.
- Header names may be localized. If the first row has six cells containing a
  GUID in column 4, it is data; otherwise it is treated as a header and skipped.
- Quoted fields and embedded commas are handled by `csv.reader`.
- Blank lines are ignored.
- A malformed row is skipped with a warning; it does not fail the source.

```csv
Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting
,SYSTEM,Process Creation,{0CCE922B-69AE-11D9-BED3-505054503030},Success and Failure,
,SYSTEM,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},Success,
,SYSTEM,File System,{0CCE921D-69AE-11D9-BED3-505054503030},No Auditing,
```

### 4.2 Facts

For each row, normalize the GUID to uppercase with braces. Store:

- `audit.setting.<GUID>` = inclusion setting (e.g., `Success and Failure`).
- `audit.name.<GUID>` = subcategory name (display/locale).
- `audit.target.<GUID>` = policy target.

Derived:

- `config.audit.process_creation` = `enabled` if the Process Creation row's
  inclusion contains `Success` or `Failure`; `disabled` if the row exists with
  `No Auditing`/empty; `unknown` if the row is absent. Match the known Process
  Creation GUID first, then the case-insensitive subcategory name
  `Process Creation`.
- `config.audit.process_creation_detail` = raw inclusion.
- `config.audit.logon` = same logic for the Logon subcategory (known GUID from
  the audit CSV, or case-insensitive name `Logon`).

If the file has zero usable rows, the parser returns zero events, a warning
(`no_audit_rows`), and no derived facts. Analysis emits `LAC-EV-013` and treats
audit facts as unknown.

---

## 5. `channels_json`

### 5.1 Shape

UTF-8 JSON from the collector; normalized from `Get-WinEvent -ListLog`.

```json
{
  "schema": "lacuna.channels/1",
  "collected_utc": "2026-11-30T12:00:06Z",
  "channels": [
    {
      "log_name": "Security",
      "is_enabled": true,
      "log_mode": "Circular",
      "maximum_size_bytes": 20971520,
      "record_count": 18422,
      "last_write_utc": "2026-11-30T11:59:58Z",
      "file_path": "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx"
    },
    {
      "log_name": "Microsoft-Windows-Sysmon/Operational",
      "is_enabled": true,
      "log_mode": "Circular",
      "maximum_size_bytes": 67108864,
      "record_count": 90211,
      "last_write_utc": "2026-11-30T11:59:59Z",
      "file_path": "C:\\Windows\\System32\\winevt\\Logs\\Microsoft-Windows-Sysmon%4Operational.evtx"
    }
  ]
}
```

### 5.2 Rules

- `schema` must be `lacuna.channels/1`.
- `channels` may be empty; analysis emits a collection/readiness finding when
  required channels are absent.
- `is_enabled`, `maximum_size_bytes`, `record_count` may be `null` if the
  collector could not read them; the parser records `unknown` rather than
  guessing.
- `last_write_utc` may be `null`; parse as UTC if present.
- Duplicate `log_name` entries: keep the first, warn.
- Channel names are compared case-insensitively for matching; original case is
  preserved for display.

### 5.3 Facts

Slug function: lowercase; replace any character not `[a-z0-9]` with `_`; collapse
repeated `_`; strip leading/trailing `_`. Examples:

- `Security` → `security`
- `Microsoft-Windows-Sysmon/Operational` → `microsoft_windows_sysmon_operational`
- `PowerShellCore/Operational` → `powershellcore_operational`

For each channel:

- `config.channel.<slug>.enabled` = bool/null.
- `config.channel.<slug>.max_size_bytes` = int/null.
- `config.channel.<slug>.record_count` = int/null.
- `config.channel.<slug>.last_write_utc` = datetime/null.
- `config.channel.<slug>.log_mode` = string/null.

Aliases used by analyzers (emit both the raw slug and the alias for known
channels; values must match):

| Raw slug | Alias prefix | Channel |
|---|---|---|
| `security` | `config.channel.security.*` | Security |
| `system` | `config.channel.system.*` | System |
| `microsoft_windows_sysmon_operational` | `config.channel.sysmon_operational.*` | Microsoft-Windows-Sysmon/Operational |
| `microsoft_windows_powershell_operational` | `config.channel.powershell_operational.*` | Microsoft-Windows-PowerShell/Operational |
| `powershellcore_operational` | `config.channel.powershell_core_operational.*` | PowerShellCore/Operational |

---

## 6. `host_json`

### 6.1 Shape

```json
{
  "schema": "lacuna.host/1",
  "collected_utc": "2026-11-30T12:00:04Z",
  "elevated": true,
  "host": {
    "name": "WS-01",
    "os_name": "Windows 11 Pro",
    "os_version": "10.0.22631",
    "build": "22631.4460",
    "architecture": "AMD64",
    "timezone": "Europe/Berlin"
  },
  "services": [
    {"name": "EventLog", "state": "Running", "start_mode": "Automatic"},
    {"name": "Sysmon64", "state": "Running", "start_mode": "Automatic"}
  ],
  "defender": {
    "available": true,
    "real_time_protection_enabled": true,
    "antivirus_enabled": true
  },
  "powershell": {
    "winps": {
      "script_block_logging": true,
      "module_logging": false,
      "transcription": false
    },
    "core": {
      "script_block_logging": false,
      "module_logging": false,
      "transcription": false
    }
  },
  "artifacts": {
    "prefetch": {"present": true, "directory": "C:\\Windows\\Prefetch", "file_count": 42},
    "amcache": {"present": true, "path": "C:\\Windows\\appcompat\\Programs\\Amcache.hve", "size": 123456},
    "srum": {"present": true, "path": "C:\\Windows\\System32\\sru\\SRUDB.dat", "size": 123456},
    "usn": {"present": true, "journal_id": "0x...", "first_usn": 123, "next_usn": 456}
  }
}
```

### 6.2 Rules and facts

- `schema` must be `lacuna.host/1`.
- `elevated` true/false/null → `config.host.elevated`.
- Host fields → `config.host.name`, `.os_name`, `.os_version`, `.build`,
  `.architecture`, `.timezone`.
- Services: case-insensitive name; any name starting with `Sysmon`:
  - `running` if any matching service state is `Running`;
  - `stopped` if at least one exists and none running;
  - `absent` if no matching service;
  - `unknown` if `services` is missing/null.
  - Fact: `config.sysmon.service_state`.
- Defender: `config.defender.realtime_enabled` bool/null.
- PowerShell:
  - `config.powershell.winps_script_block_logging`
  - `config.powershell.winps_module_logging`
  - `config.powershell.winps_transcription`
  - `config.powershell.core_script_block_logging`
  - `config.powershell.core_module_logging`
  - `config.powershell.core_transcription`
- Artifacts:
  - `config.artifacts.prefetch_present`, `.prefetch_count`
  - `config.artifacts.amcache_present`
  - `config.artifacts.srum_present`
  - `config.artifacts.usn_present`
- Missing sections are `null`/unknown, never `false`.

---

## 7. `file_listing_json`

### 7.1 Shape

```json
{
  "schema": "lacuna.file_listing/1",
  "artifact": "prefetch",
  "root": "C:\\Windows\\Prefetch",
  "collected_utc": "2026-11-30T12:00:07Z",
  "files": [
    {
      "name": "RUNDLL32.EXE-4A1B2C3D.pf",
      "path": "C:\\Windows\\Prefetch\\RUNDLL32.EXE-4A1B2C3D.pf",
      "size": 12345,
      "created_utc": "2026-11-29T10:15:20Z",
      "modified_utc": "2026-11-29T10:15:31Z",
      "accessed_utc": "2026-11-29T10:15:31Z"
    }
  ]
}
```

### 7.2 Rules

- `schema` must be `lacuna.file_listing/1`.
- v0.1 recognizes `artifact: "prefetch"`. Other values are accepted as generic
  artifacts but do not drive findings; record an info warning.
- `files` may be empty; this distinguishes "empty directory" from "not
  collected".
- Required per file: `name`; `path` optional; `size` optional; timestamps
  optional.
- Artifact kind: `prefetch_file`.
- `timestamp_utc`: `modified_utc` (Prefetch last-run proxy). If absent, the
  artifact is retained but excluded from time-window activity.
- `artifact_id`: deterministic hash of source, kind, path/name.
- Prefetch image name: match `^(?P<image>.+)-[0-9A-Fa-f]{8}\.pf$`; otherwise use
  the filename stem. Used only for weak corroboration/coverage, never as proof
  of execution.
- Facts: `artifact.prefetch.count`, `artifact.prefetch.earliest_utc`,
  `artifact.prefetch.latest_utc`; activity fact `activity.prefetch_executions`
  counts files with `modified_utc` in window.

---

## 8. `reg_text`

### 8.1 Encoding and shape

Standard `reg export` text, typically UTF-16LE with BOM. UTF-8 is also accepted.
The parser:

- Reads the `Windows Registry Editor Version 5.00` header (or `REGEDIT4`).
- Recognizes `[HKEY...]` keys and `"Name"=value` lines.
- Supports `dword:`, `qword:`, `"string"`, and `hex:` values for the whitelisted
  keys; other types are ignored with an info warning.
- Ignores keys outside the whitelist without warning (the export can be broad).
- Handles line continuations (`\`) for hex values.

### 8.2 Whitelist and facts

| Key prefix | Values | Facts |
|---|---|---|
| `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging` | `EnableScriptBlockLogging` (DWORD) | `config.powershell.winps_script_block_logging` |
| `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging` | `EnableModuleLogging` | `config.powershell.winps_module_logging` |
| `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription` | `EnableTranscripting` | `config.powershell.winps_transcription` |
| `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging` | `EnableScriptBlockLogging` | `config.powershell.core_script_block_logging` |
| `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging` | `EnableModuleLogging` | `config.powershell.core_module_logging` |
| `HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PowerShellCore\Transcription` | `EnableTranscripting` | `config.powershell.core_transcription` |
| `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\<channel>` | `Enabled`, `MaxSize` | `config.channel.<slug>.enabled` / `.max_size_bytes` |
| `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\EventLog` | `Enabled` (per channel subkey) | `config.channel.<slug>.enabled` (corroboration only) |

DWORD `1` → true, `0` → false; other values → warning + null. Missing values →
no fact. Priority 20; `host_json` (30) wins on conflict.

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging]
"EnableScriptBlockLogging"=dword:00000001

[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Sysmon/Operational]
"Enabled"=dword:00000001
"MaxSize"=dword:04000000
```

---

## 9. `jsonl_events`

### 9.1 Shape

One UTF-8 JSON object per line. Blank lines ignored. Maximum line length 1 MiB.

```json
{"timestamp_utc":"2026-11-29T10:15:30Z","channel":"Security","provider":"Microsoft-Windows-Security-Auditing","event_code":4688,"record_id":2814,"computer":"WS-01","user":"analyst","fields":{"NewProcessName":"C:\\Windows\\System32\\rundll32.exe","CommandLine":"rundll32.exe example.dll,Entry"}}
```

### 9.2 Rules

- Required: `timestamp_utc` (ISO UTC), `fields` (object of string/number/bool
  values, coerced to strings, capped).
- Optional: `channel`, `provider`, `event_code`, `record_id`, `computer`,
  `user`, `record_uid`.
- `record_uid`: provided value, else `record_id:<id>`, else `ordinal:<n>`.
- `event_uid`: hash(source_id, record_uid).
- `source_kind`: `jsonl_events`.
- `raw_ref`: `jsonl:<line number>`.
- Unknown keys are ignored with an info warning per file (not per line).

This kind exists for synthetic tests and interop with collectors that already
normalize events. It is not a substitute for the other schemas; do not use it to
launder malformed data.

---

## 10. Timestamps, encoding, and normalization

### 10.1 Timestamps

- Accept ISO 8601 with `Z` or `+00:00`; require a timezone; convert to UTC.
- Up to 7 fractional digits; truncate to microseconds for `datetime`; keep
  `timestamp_raw` for evidence.
- Reject naive datetimes.
- Report formatting: `YYYY-MM-DDTHH:MM:SSZ` (seconds; no fractional part).
  Evidence excerpts may include the raw timestamp.
- A source `collected_utc` earlier than an event timestamp is anomalous
  (`LAC-EV-006`), not a parse error.

### 10.2 Encoding

| Kind | Accept |
|---|---|
| JSON / JSONL | UTF-8, optional BOM; UTF-16LE with BOM tolerated |
| CSV | UTF-8/UTF-16LE with BOM; delimiter comma |
| XML | UTF-8 optional BOM; UTF-16LE with BOM |
| `.reg` | UTF-16LE with BOM (standard); UTF-8 accepted |
| `manifest.json` | UTF-8 optional BOM |

Decoding errors skip the source or line with a warning; never use `errors=
"replace"` silently. If bytes cannot be decoded, report the offset and fail that
source.

### 10.3 Field normalization

- Trim leading/trailing whitespace; preserve internal whitespace.
- Replace unpaired surrogates and NUL with `\uFFFD`/empty; never emit invalid
  Unicode.
- Truncate at the configured character limit; record a warning with the original
  length.
- Field keys are case-sensitive for lookup but analyzers use a case-insensitive
  helper when the source is known to vary.
- Never include full event messages, script blocks, command lines longer than the
  excerpt limit, or credential-like values in reports. A command line may be
  included up to 300 chars after sanitization.

---

## 11. Bundle examples

### 11.1 Clean minimal

```text
tests/fixtures/bundles/clean_minimal/
  manifest.json
  sources/
    evtx-security.xml
    evtx-system.xml
    evtx-sysmon.xml
    evtx-powershell.xml
    auditpol.csv
    channels.json
    host.json
    prefetch.json
```

- Window: 24 hours.
- Security: 4624, 4688, 4719 (addition), no 1102.
- System: 7036 normal service events, no 104.
- Sysmon: process/file events matching 4688.
- PowerShell: 4104 matching powershell.exe executions.
- Audit: Process Creation, Logon enabled.
- Channels: all selected enabled, sizes ≥ 64 MiB.
- Host: Sysmon running, PowerShell logging enabled.
- Prefetch: 5 files matching executions.
- Expected: zero `high`/`critical` findings.

### 11.2 Tampered

Any copy of a valid bundle with one source byte changed. `verify` exits 3 with
`hash_mismatch`; `analyze` refuses unless `--allow-unverified`, which emits
`LAC-EV-014` and treats the affected source as unavailable.

---

## 12. Limits and failure behavior

| Condition | Behavior |
|---|---|
| Manifest > 1 MiB | `BundleError`, exit 3 |
| Source > 512 MiB | `IntegrityIssue`/`LAC-EV-013`, source unavailable; analysis continues |
| Total > 2 GiB | same |
| Events > 1,000,000 | parser stops, warning + `LAC-EV-013`; partial source is `degraded` |
| Missing file | `LAC-EV-013`; source unavailable |
| Hash mismatch | `LAC-EV-014`; fail closed unless `--allow-unverified` |
| Unknown kind | `BundleError`, exit 3 |
| Unknown schema | `BundleError`, exit 3 |
| Path escape/symlink | `BundleError`, exit 3; never read outside root |
| Malformed event | skip + warning; count in `parse_errors` |
| Empty source | keep source with 0 events; analysis decides whether that is meaningful |

The bundle format is versioned by `schema`. v0.1 accepts only
`lacuna.bundle/1`. Adding optional fields is allowed; changing required fields or
semantics requires a new schema version and a migration note.
