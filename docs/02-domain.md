# 02 — Domain Specification: Evidence Trust

**Status:** frozen for v0.1. Implementation must follow this document.
**Audience:** analysis agent (A2), reviewer (A7), and any human checking whether a
finding is justified.

This document defines what Lacuna means by trust, which Windows facts it uses,
how expectations are evaluated, and where the heuristics are weak. Read it with
`docs/05-findings.md`, which defines the exact finding catalog and language.

---

## 1. Epistemic stance

Lacuna assesses **evidence**, not people, malware, or intent.

- A finding is a statement about the condition of the evidence and what it can
  support.
- "No event" is never reported as "no activity". It is reported as a gap,
  suppression, retention loss, parse failure, collection gap, or nothing when
  there is no basis for a finding.
- Every absence-based finding must identify the observation that makes the
  absence meaningful (another source's activity, a configuration expectation, a
  suppression event, or a source comparison).
- If the data cannot decide, the expectation is `indeterminate` and no finding is
  emitted.
- The tool never outputs "compromised", "attacker", "malicious", or "exfiltrated"
  as a conclusion. Use "unexpected", "unexplained", "suppressed", "not
  supported by this source".

---

## 2. Definitions

| Term | Definition |
|---|---|
| **Window** | Intended investigation interval `[start_utc, end_utc]`, from the manifest. If absent, it is inferred from events and marked `window_inferred`; coverage findings are then limited. |
| **Source** | One manifest-listed evidence file and its parsed representation. |
| **Continuity source** | A source whose event stream is expected to be continuous when the host is active: Security, System, Sysmon/Operational, PowerShell/Operational, PowerShellCore/Operational. Config and listing sources are not continuity sources. |
| **Event** | A normalized record with a UTC timestamp, source, channel, provider, event code, record ID, user, fields, and raw reference. |
| **Artifact** | A metadata record from a file listing. v0.1 uses Prefetch file metadata only; file content is never parsed. |
| **Fact** | A named typed value derived from a source or a cross-source computation. Facts are the only inputs to expectations. |
| **Expectation** | A declarative rule that tests whether required evidence exists or whether a fact comparison holds. Status: `satisfied`, `unsatisfied`, `indeterminate`, `not_applicable`. |
| **Trust state** | Per-source summary: `trusted`, `degraded`, `suppressed`, `unavailable`. Not a score. |
| **Suppression** | Evidence that a source or capability was intentionally or operationally disabled/cleared/interrupted during the window. Requires a direct event or configuration fact plus context. |
| **Degradation** | A source is present but incomplete, discontinuous, malformed, or inconsistent. Not proof of intent. |
| **Finding** | An explainable, evidence-linked conclusion with severity, confidence, alternatives, recommendations, and ATT&CK mapping. |
| **Coverage** | Capability-level view: `observed`, `partial`, `blind`, or `not_collected`. |
| **Confidence** | Strength of the finding given the evidence: `high`, `medium`, `low`. Defined in §11. |
| **Severity** | Impact on the investigation if the finding is true: `critical`, `high`, `medium`, `low`, `info`. Defined in §12. |

**Trust is not a percentage.** Do not compute a numeric score. Source states are
categorical and reason-bearing; coverage is categorical.

---

## 3. Trust-state model

### 3.1 States

| State | Meaning | Typical causes |
|---|---|---|
| `trusted` | Source was collected, parsed, covers its expected role, and has no integrity findings. | No findings affecting the source; events present or legitimately empty. |
| `degraded` | Source is usable but incomplete or inconsistent. | Unexplained gap, retention loss, clock anomaly, partial parse failure, cross-source disagreement, audit policy weakened, channel undersized. |
| `suppressed` | Evidence shows the source or its capability was cleared, stopped, or disabled during the window. | 1102/104, 1100/6006/7036, Sysmon 4 stop, channel disabled. |
| `unavailable` | Source was not collected, is unreadable, or parsed to zero events when content was expected. | Not in manifest, missing file, parse failure, channel not found. |

### 3.2 Precedence

For a single source: `unavailable` > `suppressed` > `degraded` > `trusted`.

A source may carry several reasons; the state is the worst, and the report lists
all reasons. A source that is `suppressed` is still `degraded` in the sense that
its coverage is incomplete; do not conflate the two in text.

### 3.3 Zero-event sources

A source with zero events is not automatically degraded. It is:

- `degraded` with reason `no_events_with_host_activity` if other continuity
  sources show activity inside the window, or
- `trusted` with a note `no_events_in_window` if no other source shows host
  activity, or
- `unavailable` if the file is missing/unparseable.

This distinction prevents an idle VM from generating a wall of findings.

### 3.4 Source versus capability

Trust is per source; coverage is per capability. Example: Security may be
`degraded` because process auditing was disabled, while logon coverage from the
same source remains `observed`. The report must show both.

### 3.5 Trust effects by finding

| Finding | Affected source | Trust effect | Affected capability |
|---|---|---|---|
| `LAC-EV-001` | Cleared channel | `suppressed` | Capability of that channel |
| `LAC-EV-002` | Security (or audit source) | `degraded` | Process/logon auditing |
| `LAC-EV-003` | Affected channels | `suppressed` if a gap follows, else `degraded` | Channel continuity |
| `LAC-EV-004` | Source with gap | `degraded` | Channel continuity |
| `LAC-EV-005` | Source with retention/end gap | `degraded` | Channel coverage |
| `LAC-EV-006` | Source with anomalous timestamps | `degraded` | Timestamp trust |
| `LAC-EV-007` | Security | `degraded` | `process_execution` |
| `LAC-EV-008` | PowerShell channel(s) | `degraded` | `powershell_execution` |
| `LAC-EV-009` | Sysmon | `suppressed` if stopped, else `degraded` | `process_execution`, `file_creation`, `registry_modification` |
| `LAC-EV-010` | Both disagreeing sources | `degraded` | `process_execution` |
| `LAC-EV-011` | Missing source | `unavailable` | Depends on source |
| `LAC-EV-012` | Channel | `degraded` (or none for hygiene) | Channel readiness |
| `LAC-EV-013` | Unparseable source | `unavailable` if zero events, else `degraded` | Source-specific |
| `LAC-EV-014` | Unverified source | `unavailable` | All |

---

## 4. Windows facts used in v0.1

All times are UTC. Event codes are decimal. Field names are case-sensitive in
XML but compared case-insensitively when normalizing.

### 4.1 Event codes

| Code | Channel | Meaning | Use |
|---|---|---|---|
| `1102` | Security | Security audit log cleared | `LAC-EV-001`; suppress Security |
| `104` | System | A non-Security log was cleared (payload names the log) | `LAC-EV-001`; suppress named channel if known |
| `1100` | Security | Event logging service shut down (also on normal shutdown) | `LAC-EV-003` |
| `6005` / `6006` | System | Event Log service started/stopped | `LAC-EV-003` context |
| `7036` | System | Service entered running/stopped state | `LAC-EV-003`, `LAC-EV-009` |
| `7040` | System | Service start type changed | `LAC-EV-009` context |
| `7045` | System | Service installed | Coverage `service_installation` (not a finding in v0.1) |
| `4719` | Security | System audit policy changed | `LAC-EV-002` |
| `4688` | Security | Process creation (if audited) | `EXP-PROC-4688`, `LAC-EV-007`, `LAC-EV-010` |
| `4689` | Security | Process termination | Corroboration only |
| `4104` | `Microsoft-Windows-PowerShell/Operational` | PowerShell script block | `EXP-PS-4104-WINPS`, `LAC-EV-008` |
| `4104` | `PowerShellCore/Operational` | PowerShell Core script block | `EXP-PS-4104-CORE`, `LAC-EV-008` |
| `1` | `Microsoft-Windows-Sysmon/Operational` | Process creation | `EXP-PROC-4688`, `EXP-SYSMON-1`, `LAC-EV-010` |
| `4` | `Microsoft-Windows-Sysmon/Operational` | Sysmon service state changed | `LAC-EV-009` |
| `16` | `Microsoft-Windows-Sysmon/Operational` | Sysmon configuration changed | `LAC-EV-009` (medium confidence) |
| `5001` | `Microsoft-Windows-Windows Defender/Operational` | Real-time protection disabled | Context only in v0.1 |
| `5007` | `Microsoft-Windows-Windows Defender/Operational` | Configuration changed | Context only in v0.1 |

**Warnings:**

- Event `104` does not necessarily name a collected channel. Parse the payload
  best-effort. If the channel is unknown, report "a non-Security log" and do not
  suppress System unless the payload names System.
- Event `1100` is written during normal shutdown. Presence alone is not
  suppression. Correlate with a following gap and a `6005` start.
- Sysmon Event ID `1` may be filtered out by configuration. Absence is not proof
  of tampering; see `LAC-EV-009` alternatives.
- `4688` requires the Process Creation audit subcategory. Command line requires
  the separate "Include command line" policy. A missing command line is not a
  process gap.

### 4.2 Audit subcategory GUIDs

The 4719 payload includes `SubcategoryGuid`, which is locale-independent. Use it
for mapping; fall back to the `auditpol` CSV row names. The audit CSV itself
provides GUID-to-name mapping. Known GUIDs:

| Subcategory | GUID | v0.1 use |
|---|---|---|
| Process Creation | `{0CCE922B-69AE-11D9-BED3-505054503030}` | `LAC-EV-002`, `EXP-PROC-4688`, `EXP-AUDIT-PROC` |

For any other auditing subcategory, resolve the GUID through the `auditpol` CSV
row (name + GUID). If a 4719 GUID is not present in the audit CSV and is not the
Process Creation GUID above, the expectation is `indeterminate` for that
subcategory. Do not guess from the localized `SubcategoryId` message number.

### 4.3 Configuration facts

| Fact | Type | Source | Meaning |
|---|---|---|---|
| `config.audit.process_creation` | `enabled` / `disabled` / `unknown` | auditpol CSV | Process Creation subcategory has Success and/or Failure auditing |
| `config.audit.process_creation_detail` | string | auditpol CSV | Raw inclusion setting |
| `config.audit.logon` | `enabled` / `disabled` / `unknown` | auditpol CSV | Logon subcategory |
| `config.powershell.winps_script_block_logging` | bool / unknown | host JSON or reg text | Windows PowerShell 5.1 script block logging |
| `config.powershell.core_script_block_logging` | bool / unknown | host JSON or reg text | PowerShell 7+ script block logging |
| `config.powershell.winps_module_logging` | bool / unknown | host JSON or reg text | Module logging |
| `config.powershell.core_module_logging` | bool / unknown | host JSON or reg text | Module logging |
| `config.sysmon.service_state` | `running` / `stopped` / `absent` / `unknown` | host JSON | Any service whose name starts with `Sysmon` |
| `config.channel.<slug>.enabled` | bool / unknown | channels JSON | `IsEnabled` at collection time |
| `config.channel.<slug>.maximum_size_bytes` | int / unknown | channels JSON | Max size at collection time |
| `config.channel.<slug>.record_count` | int / unknown | channels JSON | Record count at collection time |
| `config.channel.sysmon_operational.enabled` | bool / unknown | channels JSON | Alias for `Microsoft-Windows-Sysmon/Operational` |
| `config.channel.powershell_operational.enabled` | bool / unknown | channels JSON | Alias for `Microsoft-Windows-PowerShell/Operational` |
| `config.channel.powershell_core_operational.enabled` | bool / unknown | channels JSON | Alias for `PowerShellCore/Operational` |
| `config.host.elevated` | bool / unknown | host JSON | Collector ran elevated |
| `config.host.build` | string / unknown | host JSON | OS build |
| `config.defender.realtime_enabled` | bool / unknown | host JSON | Context only |

The raw slug is computed as in `docs/04-bundle-format.md` §5.3
(`PowerShellCore/Operational` → `powershellcore_operational`). The three
human-readable aliases above are also emitted for the known channels; both the
raw slug and the alias must carry the same value. Expectations use the aliases.

PowerShell logging keys (both must be read):

- Windows PowerShell:
  `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`
  value `EnableScriptBlockLogging` (DWORD).
- PowerShell Core:
  `HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging`
  value `EnableScriptBlockLogging` (DWORD).

Per Microsoft documentation, Windows PowerShell 7+ writes 4104 to
`PowerShellCore/Operational`; Windows PowerShell 5.1 writes to
`Microsoft-Windows-PowerShell/Operational`. Do not expect 4104 in the wrong
channel.

### 4.4 Activity facts

| Fact | Type | Derivation |
|---|---|---|
| `activity.executions_sysmon` | int | Sysmon `1` events in window |
| `activity.executions_4688` | int | Security `4688` events in window |
| `activity.executions_any` | int | `executions_sysmon + executions_4688` (may double count; applicability only) |
| `activity.prefetch_executions` | int | Prefetch artifacts with `modified_utc` in window |
| `activity.winps_invocations` | int | 4688/Sysmon 1 where image basename is `powershell.exe` |
| `activity.core_invocations` | int | 4688/Sysmon 1 where image basename is `pwsh.exe` |
| `activity.ps_4104_winps` | int | 4104 in `Microsoft-Windows-PowerShell/Operational` |
| `activity.ps_4104_core` | int | 4104 in `PowerShellCore/Operational` |
| `activity.sysmon_other_events` | int | Sysmon events with code != 1 in window |
| `activity.clear_events` | int | 1102 + 104 in window |
| `activity.audit_changes` | int | 4719 in window |
| `activity.service_interruptions` | int | 1100 + 6006 + 7036/7040 for EventLog/Sysmon |
| `activity.sysmon_config_changes` | int | Sysmon 16 in window |
| `activity.earliest_utc` / `latest_utc` | datetime | Min/max event time across continuity sources, excluding clock-anomalous events (`timestamp > collected_utc + 300 s`) |
| `activity.host_last_utc` | datetime | Same as `latest_utc` (kept for readability) |

Clock-anomalous events are still reported by `LAC-EV-006`, but excluded from
gap, retention, and activity-span calculations because their ordering is
unreliable.

### 4.5 Source facts

| Fact | Type | Meaning |
|---|---|---|
| `source.<source_id>.present` | bool | Source is in the manifest and parsed (even with zero events) |
| `source.<source_id>.kind` | string | Source kind from the manifest |
| `source.<source_id>.events` | int | Parsed event count |
| `source.<source_id>.artifacts` | int | Parsed artifact count |
| `source.<source_id>.first_utc` / `last_utc` | datetime | Event span |
| `source.<source_id>.parse_errors` | int | Skipped/unparseable records |
| `source.<source_id>.suppressed` | bool | Any clear/service-stop evidence for this source/channel |
| `source.<source_id>.suppression_reason` | string | `clear_1102`, `clear_104`, `service_stop`, `sysmon_stop`, `channel_disabled`, `none`, `unknown` |
| `source.<source_id>.channel` | string | Channel name if applicable |

### 4.5.1 Canonical source IDs

v0.1 expectations and source facts use **canonical source IDs**. A bundle that
wants to participate in expectation findings must use these IDs:

| Source ID | Kind | Channel/role |
|---|---|---|
| `evtx-security` | `evtx_xml` | Security |
| `evtx-system` | `evtx_xml` | System |
| `evtx-sysmon` | `evtx_xml` | `Microsoft-Windows-Sysmon/Operational` |
| `evtx-powershell` | `evtx_xml` | `Microsoft-Windows-PowerShell/Operational` |
| `evtx-powershell-core` | `evtx_xml` | `PowerShellCore/Operational` |
| `evtx-defender` | `evtx_xml` | `Microsoft-Windows-Windows Defender/Operational` |
| `auditpol` | `auditpol_csv` | audit policy snapshot |
| `channels` | `channels_json` | channel state |
| `host` | `host_json` | host snapshot |
| `prefetch` | `file_listing_json` | Prefetch metadata |
| `registry` | `reg_text` | targeted registry export |

Additional sources may use other IDs. They are parsed and reported, but
expectations that name a canonical ID become `indeterminate` if that ID is
absent. The analysis engine must look up canonical IDs, not hard-code filenames.
If a bundle uses a non-canonical ID for a required role, the collector/author
must rename it; Lacuna does not guess aliases in v0.1.

Source facts are keyed by these IDs (`source.evtx-security.present`, etc.).
Expectations also match event channels by name where possible, so a missing
canonical source produces a collection finding, not a false absence finding.

### 4.6 Bundle facts

| Fact | Type | Meaning |
|---|---|---|
| `bundle.verified` | bool | All listed sources matched size and SHA-256 |
| `bundle.sources_total` | int | Manifest source count |
| `bundle.window_explicit` | bool | Manifest `window` present and valid |
| `window.start_utc` / `end_utc` | datetime | Effective window (explicit or inferred) |
| `window.duration_seconds` | int | End minus start |

---

## 5. Window and coverage

### 5.1 Window resolution

1. If `manifest.window` is present and valid (`start < end`), use it and set
   `bundle.window_explicit = true`.
2. Otherwise infer from parsed events: `start = min(event.time)`, `end =
   max(event.time)`, set `bundle.window_explicit = false`, and emit an
   informational warning (`window_inferred`).
3. If there are no events either way, the window is undefined. `analyze` still
   runs: collection findings and parse findings are emitted; coverage and
   expectation findings are `indeterminate`. The report says "window unknown".

Coverage findings (`LAC-EV-005`) are only emitted for explicit windows. Inferred
windows do not support retention claims.

### 5.2 Source span and coverage

For each continuity source:

- `first_utc`, `last_utc` from its events.
- `span_fraction = max(0, min(last, window.end) - max(first, window.start)) /
  (window.end - window.start)`.
- This is informational, not a trust score. A low span can be legitimate idleness
  or a shift-based host.

Do not equate `span_fraction < 1` with suppression. Use the expectation and gap
rules with cross-source activity.

### 5.3 Coverage capabilities

| Capability | Evidence sources | v0.1 state |
|---|---|---|
| `process_execution` | Security 4688, Sysmon 1, Prefetch metadata | `observed` if ≥1 source has events and no suppression; `partial` if one source degraded; `blind` if all absent/suppressed; `not_collected` if sources missing |
| `powershell_execution` | 4104 in either PowerShell channel; 4688/Sysmon 1 command lines | same logic |
| `logon_activity` | Security 4624/4625/4634/4647/4648 | `observed` if Security present and logon events exist; `partial` if Security degraded; otherwise `blind`/`not_collected` |
| `service_installation` | System 7045, Security 4697 | `observed` if present |
| `log_integrity` | Security/System 1102/104/1100/4719/7036 | `observed` if the channel is present and no clear; `partial` if suppression; `blind` if missing |
| `file_creation` | Sysmon 11 | observed/partial/blind from Sysmon |

The coverage table is derived; it does not emit new finding types. It must state
which sources support each capability and which findings limit it.

---

## 6. Gap detection (LAC-EV-004)

A gap is an interval between consecutive events in a continuity source that is
large relative to that source's normal cadence **and** coincides with activity in
another source.

### 6.1 Algorithm

Inputs: sorted events per source, window, options.

0. Exclude events that fail the collection-time check
   (`timestamp_utc > collected_utc + 300 s`); they are reported by `LAC-EV-006`
   and must not distort gaps.
1. Deduplicate by `event_uid`; sort by `(timestamp_utc, record_uid)`.
2. If fewer than `gap_min_events` (default 10) events, skip. Not enough baseline.
3. Compute consecutive deltas. `median_delta` = median of deltas. If
   `median_delta <= 0`, skip.
4. For each consecutive pair `(a, b)`:
   - `duration = b.time - a.time`.
   - Candidate if `duration >= gap_min_seconds` (default 21600 = 6 h) **and**
     `duration >= gap_median_factor * median_delta` (default 10).
   - Require cross-source activity: at least one event from a different
     continuity source with `a.time < t < b.time`. Config/list sources do not
     count.
   - If a suppression event (1102/104/1100/6006/7036 for the channel, Sysmon 4
     stop) lies at `a`, inside, or at `b`, do not emit `LAC-EV-004`; the
     suppression finding explains it.
5. Keep the top `max_findings_per_type` (50) by `(duration, cross_source_count)`.
6. Emit one finding per gap with:
   - source, channel,
   - gap start/end and duration,
   - median delta,
   - cross-source witness count and examples (up to 3),
   - severity medium, high if duration ≥ 24 h and witness count ≥ 10,
   - confidence medium (direct times + witness), low if the source has clock
     anomalies (`LAC-EV-006`).

**Do not** emit gaps before the first event or after the last event; those are
retention/end coverage (`LAC-EV-005`).

### 6.2 Why this is conservative

- Idle hosts have low event rates; a 6-hour quiet period is normal. Requiring
  another source to show activity prevents idle-host noise.
- A 6-hour gap on a busy domain controller is unusual; on a lab VM it may be
  normal. The report states the witness activity so the analyst can judge.
- Thresholds are defaults, documented, and exposed in `AnalysisOptions` for
  tests and advanced use. They are not configurable per finding in v0.1.

---

## 7. Expectation catalog

### 7.1 DSL

Catalog file: `src/lacuna/catalog/expectations.yaml`.
Schema: `lacuna.expectations/1`.

```yaml
schema: lacuna.expectations/1
version: 1
expectations:
  - id: EXP-EXAMPLE
    version: 1
    kind: event_presence | fact_check | source_presence
    title: string
    description: string
    applies_when:
      all:
        - {fact: <name>, op: <op>, value: <scalar>}
    expect:
      any_of:                       # event_presence / fact_check
        - {channel: <name>, event_code: <int>, min_count: 1, within_window: true}
      all_of:                       # fact_check
        - {fact: <name>, op: <op>, value: <scalar>}
      sources: [<source_id>]        # source_presence, by canonical ID
      kinds: [<source_kind>]        # source_presence, by source kind
    missing_source: indeterminate | unsatisfied   # event_presence; default indeterminate
    on_unsatisfied:
      finding: LAC-EV-XXX | null
      severity: critical|high|medium|low|info
      confidence: high|medium|low
    on_indeterminate:
      reason: string
    rationale: string
    limitations: string
    attack: [Txxxx]
    references: [url]
```

**Operators:** `eq`, `neq`, `lt`, `lte`, `gt`, `gte`, `in`, `contains`, `exists`.

- Missing fact in `applies_when` → `indeterminate`, unless the clause has
  `missing: ignore` (not used in v0.1).
- Missing fact in `expect` → `indeterminate`.
- For `event_presence`, an expected channel is "available" only if a source with
  that channel parsed at least one event or was collected with zero events. If
  the channel source is absent/unavailable, use `missing_source`:
  - `indeterminate` (default) when a collection finding explains the absence
    (Security/System; `LAC-EV-011`);
  - `unsatisfied` when the absence itself is the finding (PowerShell channels
    with logging enabled; `LAC-EV-008`). A missing Sysmon source is a collection
    gap (`LAC-EV-011`), not 009.
- If the expected source is `suppressed` (`source.<id>.suppressed == true`), the
  expectation is `indeterminate`; the suppression finding explains the absence.
- If the expected source parsed to zero usable events with
  `source.<id>.parse_errors > 0` (or a parser exception), the expectation is
  `indeterminate`; `LAC-EV-013` explains the parse failure. Do not turn a broken
  parser into a telemetry-gap finding (007/008).
- `within_window: true` filters events to `[window.start, window.end]`.
- `fact_check` supports `value_fact` and `offset_seconds`:
  effective expected value = value of `value_fact` + `offset_seconds`.
  Example: `first_utc <= earliest_utc + 3600`.
- `source_presence`: satisfied only if every listed source ID (and/or kind) is
  present. `sources` and `kinds` may be used together; both lists must be
  satisfied. Use `kinds` for collection context (for example, host/audit/channel
  sources) and `sources` for canonical event sources.
- `on_unsatisfied.finding: null` means the expectation is reported but produces
  no finding (readiness-only). v0.1 uses this only if explicitly listed.
- `on_unsatisfied.severity` is the default/floor. Finding-specific rules in
  `docs/05-findings.md` may escalate it: `LAC-EV-005` becomes `high` when the
  missing span is ≥ 24 h; `LAC-EV-009` becomes `high` when the Sysmon service
  stopped. Do not lower a finding below the catalog default without an explicit
  rule in `docs/05`.

**Status logic:**

1. Evaluate `applies_when`:
   - missing fact → `indeterminate`
   - false → `not_applicable`
   - true → continue
2. Evaluate `expect`:
   - satisfied → `satisfied`
   - not satisfied → `unsatisfied` (emit `on_unsatisfied` if finding is set)
   - data unavailable → `indeterminate`
3. A suppressed expected source → `indeterminate` with reason `source_suppressed`.

### 7.2 Catalog (v0.1, 10 expectations)

#### EXP-PROC-4688

```yaml
id: EXP-PROC-4688
kind: event_presence
title: Process creation auditing yields 4688 for observed executions
applies_when:
  all:
    - {fact: config.audit.process_creation, op: eq, value: enabled}
    - {fact: activity.executions_sysmon, op: gte, value: 1}
expect:
  any_of:
    - {channel: Security, event_code: 4688, min_count: 1, within_window: true}
on_unsatisfied: {finding: LAC-EV-007, severity: high, confidence: medium}
rationale: >
  Process Creation auditing is enabled. Sysmon independently observed process
  creation. If Security is intact and not suppressed, 4688 should exist for at
  least some of those executions.
limitations: >
  Sysmon may include processes that 4688 filters do not (for example, short-lived
  system processes). A single missing event is not a gap; the expectation needs
  Sysmon activity and a zero 4688 count.
attack: [T1059]
```

#### EXP-PS-4104-WINPS

```yaml
id: EXP-PS-4104-WINPS
kind: event_presence
title: Windows PowerShell script block logging yields 4104
applies_when:
  all:
    - {fact: config.powershell.winps_script_block_logging, op: eq, value: true}
    - {fact: activity.winps_invocations, op: gte, value: 1}
missing_source: unsatisfied
expect:
  any_of:
    - {channel: Microsoft-Windows-PowerShell/Operational, event_code: 4104, min_count: 1}
on_unsatisfied: {finding: LAC-EV-008, severity: medium, confidence: medium}
rationale: >
  Script block logging is enabled for Windows PowerShell and powershell.exe ran
  in the window. The operational channel should contain at least one 4104.
limitations: >
  Logging applies to new sessions; a process started before the policy took
  effect may not log. A single invocation is weak evidence. The finding says
  "missing or not observed", not "tampered".
attack: [T1059.001]
```

#### EXP-PS-4104-CORE

```yaml
id: EXP-PS-4104-CORE
kind: event_presence
title: PowerShell Core script block logging yields 4104
applies_when:
  all:
    - {fact: config.powershell.core_script_block_logging, op: eq, value: true}
    - {fact: activity.core_invocations, op: gte, value: 1}
missing_source: unsatisfied
expect:
  any_of:
    - {channel: PowerShellCore/Operational, event_code: 4104, min_count: 1}
on_unsatisfied: {finding: LAC-EV-008, severity: medium, confidence: medium}
rationale: >
  Script block logging is enabled for PowerShell Core and pwsh.exe ran in the
  window. The PowerShellCore operational channel should contain at least one
  4104.
limitations: >
  Logging applies to new sessions; a process started before the policy took
  effect may not log. A single invocation is weak evidence. The finding says
  "missing or not observed", not "tampered".
attack: [T1059.001]
```

#### EXP-SYSMON-1

```yaml
id: EXP-SYSMON-1
kind: event_presence
title: Sysmon process creation appears while Sysmon is logging other events
applies_when:
  all:
    - {fact: config.sysmon.service_state, op: eq, value: running}
    - {fact: config.channel.sysmon_operational.enabled, op: eq, value: true}
    - {fact: activity.executions_4688, op: gte, value: 1}
    - {fact: activity.sysmon_other_events, op: gte, value: 1}
expect:
  any_of:
    - {channel: Microsoft-Windows-Sysmon/Operational, event_code: 1, min_count: 1}
on_unsatisfied: {finding: LAC-EV-009, severity: medium, confidence: low}
rationale: >
  Sysmon is running and writing other event types, and Security 4688 shows
  process execution, but no Sysmon process-creation event exists.
limitations: >
  Sysmon configuration may exclude Event ID 1. Absence is a configuration or
  telemetry question, not proof of tampering. Confidence is deliberately low.
attack: [T1562.001]
```

#### EXP-SEC-RETENTION

```yaml
id: EXP-SEC-RETENTION
kind: fact_check
title: Security evidence starts near the earliest host activity
applies_when:
  all:
    - {fact: source.evtx-security.present, op: eq, value: true}
    - {fact: source.evtx-security.suppressed, op: eq, value: false}
    - {fact: bundle.window_explicit, op: eq, value: true}
    - {fact: activity.earliest_utc, op: exists}
expect:
  any_of:
    - {fact: source.evtx-security.first_utc, op: lte, value_fact: activity.earliest_utc, offset_seconds: 3600}
on_unsatisfied: {finding: LAC-EV-005, severity: medium, confidence: medium}
rationale: >
  Another source shows host activity at least an hour before Security's first
  event. Security either retained less history or was not collected for the
  earlier period.
limitations: >
  Security may legitimately have no event at the earliest activity (for example,
  a process that generates Sysmon but not Security). The finding is about the
  span, not a specific event.
attack: [T1070]
```

#### EXP-SEC-END

```yaml
id: EXP-SEC-END
kind: fact_check
title: Security evidence extends near the latest host activity
applies_when:
  all:
    - {fact: source.evtx-security.present, op: eq, value: true}
    - {fact: source.evtx-security.suppressed, op: eq, value: false}
    - {fact: bundle.window_explicit, op: eq, value: true}
    - {fact: activity.latest_utc, op: exists}
expect:
  any_of:
    - {fact: source.evtx-security.last_utc, op: gte, value_fact: activity.latest_utc, offset_seconds: -3600}
on_unsatisfied: {finding: LAC-EV-005, severity: medium, confidence: medium}
rationale: >
  Another source shows host activity more than an hour after Security's last
  event. The Security source stops early or was truncated.
limitations: >
  The last event in a channel is not a heartbeat; a quiet period at the end can
  be legitimate. The witness activity and the one-hour slack are stated in the
  report.
attack: [T1070]
```

#### EXP-SYS-END

```yaml
id: EXP-SYS-END
kind: fact_check
title: System evidence extends near the latest host activity
applies_when:
  all:
    - {fact: source.evtx-system.present, op: eq, value: true}
    - {fact: source.evtx-system.suppressed, op: eq, value: false}
    - {fact: bundle.window_explicit, op: eq, value: true}
    - {fact: activity.latest_utc, op: exists}
expect:
  any_of:
    - {fact: source.evtx-system.last_utc, op: gte, value_fact: activity.latest_utc, offset_seconds: -3600}
on_unsatisfied: {finding: LAC-EV-005, severity: medium, confidence: medium}
rationale: >
  Another source shows host activity more than an hour after System's last
  event. The System source stops early or was truncated.
limitations: >
  The last event in a channel is not a heartbeat; a quiet period at the end can
  be legitimate. The witness activity and the one-hour slack are stated in the
  report.
attack: [T1070]
```

#### EXP-AUDIT-PROC

```yaml
id: EXP-AUDIT-PROC
kind: fact_check
title: At least one process-execution telemetry source is configured
applies_when:
  all:
    - {fact: config.audit.process_creation, op: eq, value: disabled}
    - {fact: config.sysmon.service_state, op: neq, value: running}
    - {fact: activity.prefetch_executions, op: gte, value: 1}
    - {fact: bundle.window_explicit, op: eq, value: true}
expect:
  any_of:
    - {fact: config.audit.process_creation, op: eq, value: enabled}
    - {fact: config.sysmon.service_state, op: eq, value: running}
on_unsatisfied: {finding: LAC-EV-002, severity: high, confidence: medium}
rationale: >
  Prefetch proves executions in the window, but process creation auditing is
  disabled and Sysmon is not running. There is no primary process telemetry.
  This is a point-in-time configuration finding, so confidence is medium.
limitations: >
  Prefetch metadata can be stale or disabled on some systems; it is used only
  when present. The finding is a readiness finding, not proof of tampering.
attack: [T1562.002]
```

#### EXP-COLLECT-SECURITY

```yaml
id: EXP-COLLECT-SECURITY
kind: source_presence
title: Security event log was collected
applies_when:
  all:
    - {fact: bundle.window_explicit, op: eq, value: true}
expect:
  sources: [evtx-security]
on_unsatisfied: {finding: LAC-EV-011, severity: high, confidence: high}
rationale: Security is the primary source for logon, process, and audit events.
limitations: A host may not have Security events in a short window; presence is
  required, not event count.
attack: []
```

#### EXP-COLLECT-CONFIG

```yaml
id: EXP-COLLECT-CONFIG
kind: source_presence
title: Host configuration context was collected
applies_when:
  all:
    - {fact: bundle.window_explicit, op: eq, value: true}
expect:
  kinds: [host_json, auditpol_csv, channels_json]
on_unsatisfied: {finding: LAC-EV-011, severity: medium, confidence: high}
rationale: >
  Host, audit-policy, and channel state are required to distinguish missing
  telemetry from disabled telemetry.
limitations: The collector may be blocked by permissions; the finding is a
  collection finding, not a host finding.
attack: []
```

### 7.3 Adding an expectation

1. Add the YAML entry with a new unique `id` and version 1.
2. Add required facts; if a fact is new, update this document and the analysis
   agent's task. Do not invent facts at runtime.
3. Add a scenario fixture that makes it `satisfied`, `unsatisfied`, and
   `indeterminate`.
4. Map it to an existing finding ID or `null`. New finding IDs require a spec
   change.
5. Update `lacuna catalog --json` output tests.

---

## 8. Corroboration (LAC-EV-010)

### 8.1 Execution tuples

From Security 4688:

- `image = fields["NewProcessName"]` (fallback `NewProcessName`, `ProcessName`)
- `command_line = fields["CommandLine"]`
- `user = fields["TargetUserName"] or fields["SubjectUserName"]`
- `time = event.timestamp_utc`

From Sysmon 1:

- `image = fields["Image"]`
- `command_line = fields["CommandLine"]`
- `user = fields["User"]`
- `time = event.timestamp_utc`

Normalize:

- basename: split on `\` and `/`, lowercase, strip quotes.
- user: lowercase; if one side is empty, ignore user in matching.
- time bucket: ±`corroboration_tolerance_seconds` (default 120).

### 8.2 Algorithm

1. If both sources are absent/suppressed, stop. Use only events inside the
   bundle window (and exclude clock-anomalous events).
2. For each Sysmon execution, find at least one 4688 execution with the same
   basename and time within tolerance (and same user if both present).
3. Count unmatched Sysmon executions.
4. If `unmatched >= min_unmatched_executions` (default 3), Security is present,
   not suppressed, `config.audit.process_creation == enabled`, and
   `activity.executions_4688 >= 1`, emit `LAC-EV-010`:
   - severity medium, confidence medium,
   - evidence: up to 5 unmatched Sysmon events,
   - facts: matched/unmatched counts,
   - alternatives: 4688 filtering, Sysmon captures short-lived processes,
     clock skew, process name normalization.
5. Do not emit the reverse direction (4688-only) in v0.1; 4688 is expected to be
   a subset of Sysmon in many configurations, and the reverse produces noise.
6. Do not use Prefetch for this finding. Prefetch is a weak witness (metadata,
   rounding, disabled on some builds) and is used only for coverage/context.

### 8.3 Why low volume

This finding is easy to over-produce. The threshold of 3 unmatched executions,
the audit-policy precondition, and the source-suppression check keep it
conservative. The report says "the sources disagree", not "one is tampered".

---

## 9. Direct findings and their triggers

This section maps the non-expectation findings to evidence. Exact language and
payload fields are in `docs/05-findings.md`.

### 9.1 LAC-EV-001 — log cleared

- Security 1102 → affected channel Security.
- System 104 → parse payload for the cleared channel. If it names System,
  affected System; if it names another collected channel, affected that channel;
  if unknown, affected "non-Security channel" and System is only degraded.
- Evidence: clear event, subject user if available, last event before and first
  after (if any), gap duration.
- Severity critical for Security/System, high for other channels.
- Confidence high.
- Suppression: affected channel suppressed. Skip 005 for that channel.

### 9.2 LAC-EV-003 — Event Log service interrupted

- 1100 in Security, 6005/6006 in System, 7036/7040 for service name `EventLog`
  or `Windows Event Log`.
- A 1100/6006 followed by a 6005 within 10 minutes is consistent with a normal
  restart; confidence medium/low. If a gap > 1 h follows and another source is
  active, confidence high and severity high.
- Evidence: service event(s), nearest events, gap.
- Suppression: affected channels suppressed if a gap follows; otherwise
  degraded.

### 9.3 LAC-EV-006 — timestamp anomaly

- Any event with `timestamp_utc > collected_utc + 300 s` (source collected time,
  else bundle created time) is anomalous.
- Also flag events with timestamps before `2000-01-01` only if the host build
  indicates a modern OS? Avoid; too speculative. v0.1 only future-vs-collection.
- One finding per source, count and up to 5 examples.
- Severity medium if > 1 h future, low if within 5 min–1 h.
- Confidence high for > 1 h, medium otherwise.
- Alternatives: VM snapshot/clock skew, collector clock, timestamp manipulation.

### 9.4 LAC-EV-012 — channel readiness

- From channels JSON:
  - Security/System/Sysmon/PowerShell disabled at collection → medium.
  - Security/System max size < 20 MiB → low (hygiene).
  - Sysmon service absent but channel exists → low/info? Use 009 if service
    state says stopped; 012 for channel state only.
- One finding per channel/reason.
- Confidence high (configuration snapshot).
- Not proof of historical suppression; say "at collection time".

### 9.5 LAC-EV-013 — parse failure

- Parser raises or returns warnings that skipped records, or a non-empty file
  yields zero events.
- Severity high for Security/System, medium otherwise.
- Evidence: source path, error type, first warning, skipped count.
- Trust: unavailable if zero events, degraded otherwise.
- Do not include raw malformed content in the report beyond a short escaped
  excerpt.

### 9.6 LAC-EV-014 — integrity failure

- Hash/size mismatch, missing listed file, path escape, symlink, duplicate source
  ID, invalid manifest, unsupported schema.
- `verify` exits 3. `analyze` refuses unless `--allow-unverified`.
- With `--allow-unverified`: critical finding, affected source unavailable,
  analysis continues with verified sources. Report prominently states that
  conclusions are limited to verified sources.
- Evidence: expected/actual hash or size, path, error.
- Confidence high.

---

## 10. Deduplication and ordering

### 10.1 Instance IDs

`instance_id = f"{finding_id}:{sha256(f'{finding_id}\x1f{dedupe_key}').hexdigest()[:12]}"`.

`dedupe_key` is stable and human-inspectable:

- clear: `"{channel}:clear:{timestamp}"`
- audit: `"{subcategory_guid}:{first_change_timestamp}"`
- service: `"{service}:{state}:{timestamp}"`
- gap: `"{source_id}:{gap_start}:{gap_end}"`
- retention: `"{source_id}:span:{start|end}"`
- clock: `"{source_id}:clock"`
- process gap: `"{source_id}:4688"`
- PowerShell gap: `"{source_id}:4104:{channel}"`
- Sysmon: `"{source_id}:sysmon"`
- disagreement: `"{source_id}:execution-mismatch"`
- collection: `"{source_id}:missing"`
- readiness: `"{channel}:readiness:{reason}"`
- parse: `"{source_id}:parse"`
- integrity: `"{source_id}:integrity"`

### 10.2 Deduplication

- Same `(finding_id, dedupe_key)` → merge: union evidence, keep max severity and
  max confidence.
- Different finding IDs are not merged, even if one explains another. The report
  may show cause and effect separately.
- Cap per finding type at 50 instances. Keep by severity desc, confidence desc,
  earliest evidence time asc, instance ID asc.
- Sort findings by severity desc, confidence desc, finding ID asc, earliest
  evidence time asc, instance ID asc.

---

## 11. Confidence rubric

| Level | Criteria | Examples |
|---|---|---|
| `high` | Direct, specific evidence from an intact source; no unresolved benign explanation that fits all facts; corroborated where required. | 1102 with timestamp and user; hash mismatch; channel disabled in snapshot with no events. |
| `medium` | Direct evidence but a plausible benign explanation remains; or a single-source inference; or configuration snapshot is point-in-time. | 4719 audit removal; retention gap; missing 4688 with Sysmon activity; normal shutdown 1100. |
| `low` | Inference from absence/timing alone; weak artifact; conflicting sources; clock uncertainty. | Sysmon 1 absent while other Sysmon events exist (config filter possible); cross-source mismatch with clock skew; 6-hour gap on an idle host. |

Rules:

- Absence-based findings are at most `medium`, except a source explicitly
  disabled with no other explanation (`high`).
- Findings based only on a gap are `medium`; if clock anomalies exist, `low`.
- Findings using Prefetch as the sole witness are `low`/`medium`; Prefetch is
  metadata, not execution truth.
- If a benign alternative remains and the report cannot discriminate it, do not
  raise confidence above `medium`.

**Indeterminate is not low confidence.** An expectation that cannot be evaluated
is `indeterminate` and produces no finding.

---

## 12. Severity rubric

| Level | Meaning | Examples |
|---|---|---|
| `critical` | Core evidence for the window is destroyed or unverifiable; conclusions spanning it are unsafe. | Security/System clear; bundle integrity failure. |
| `high` | A major capability is blind or a source is missing for the window. | Process auditing disabled with Prefetch activity; no 4688 despite Sysmon; Security retention/end gap > 24 h; Sysmon stopped. |
| `medium` | Partial degradation, ambiguity, or readiness issue inside the window. | Unexplained gap < 24 h; clock anomaly; cross-source disagreement; non-critical channel disabled. |
| `low` | Hygiene or readiness outside the window; minor parse warnings; undersized channel. | Security max size 20 MiB; a few skipped records. |
| `info` | Observation with no trust impact. | Window inferred; source empty with no host activity. |

Severity is about **investigation impact**, not attacker severity. A normal
administrator clearing a log is still `critical` for the evidence, because the
evidence is gone; the alternatives state that the cause may be benign.

---

## 13. ATT&CK mapping

| Finding | Techniques | Note |
|---|---|---|
| `LAC-EV-001` | T1070.001 | Clear Windows Event Logs |
| `LAC-EV-002` | T1562.002 | Disable Windows Event Logging |
| `LAC-EV-003` | T1562.002 | Service interruption |
| `LAC-EV-004` | T1070 | Indicator removal (generic) |
| `LAC-EV-005` | T1070 | Retention/collection gap |
| `LAC-EV-006` | T1070.006 | Timestomp (candidate explanation) |
| `LAC-EV-007` | T1059 | Process telemetry affects script execution visibility |
| `LAC-EV-008` | T1059.001 | PowerShell |
| `LAC-EV-009` | T1562.001 | Disable or Modify Tools |
| `LAC-EV-010` | T1059 | Execution evidence disagreement |
| `LAC-EV-011` | — | Collection issue; no technique claim |
| `LAC-EV-012` | T1562.002 / T1562.001 | Depending on channel; readiness only |
| `LAC-EV-013` | — | Parse issue |
| `LAC-EV-014` | — | Integrity issue |

ATT&CK mapping is for prioritization and reporting, not attribution. A finding
does not prove the technique occurred.

---

## 14. False-positive traps and required alternatives

Every finding must include the relevant alternatives from this list:

| Situation | Alternative to state |
|---|---|
| 1102/104 | Authorized log maintenance, retention policy, backup script, administrator action. |
| 4719 | Planned audit policy change, GPO refresh, security hardening, test. |
| 1100/6006 | Normal shutdown/restart, Windows Update, crash. |
| Gap | Idle host, low activity, time shift, workload change. |
| Retention/end gap | Log rotation, retention policy, delayed collection, source not needed for the period. |
| Future timestamp | VM snapshot, clock skew, collector clock, timezone bug, timestamp manipulation. |
| Missing 4688 | Audit subcategory changed mid-window, filtering, short-lived processes, Sysmon-only capture. |
| Missing 4104 | Logging enabled after session start, protected event logging, channel disabled, script block not processed. |
| Sysmon missing 1 | Configuration filter excludes Event ID 1, driver/service issue, channel issue. |
| Cross-source mismatch | Clock skew, PID reuse, image name normalization, short-lived process, filtering. |
| Channel disabled | Deliberate policy, GPO, resource constraints, test host. |
| Parse failure | Truncated export, encoding, unsupported event version, collector bug. |
| Integrity failure | Transfer corruption, partial copy, wrong bundle version. |

If an alternative is known to be false from evidence, say so. If it remains
possible, do not raise confidence above `medium`.

---

## 15. Limitations (v0.1)

1. **Heuristics, not ground truth.** Gap, retention, and expectation rules are
   conservative but can still misfire on unusual hosts.
2. **Point-in-time configuration.** `auditpol` and channel state are snapshots
   at collection time, not necessarily the state during the window. 4719 and
   service events provide historical evidence only when present.
3. **No binary parsing.** EVTX XML and `.reg` text are decoded by the collector's
   exporter; Lacuna does not verify the exporter's fidelity. A malicious
   exporter or tampered XML can lie consistently.
4. **No full anti-forensics coverage.** Lacuna does not detect every timestomp,
   USN deletion, Prefetch manipulation, or memory-resident technique. It
   assesses the sources it is given.
5. **No intent.** A cleared log, disabled audit policy, or stopped Sysmon can be
   authorized administration. Findings state evidence condition, not malice.
6. **Prefetch is weak.** Metadata is used for coverage/context only; it is not
   proof of execution and may be disabled.
7. **Clock trust.** If the host clock is wrong, timestamps and gaps are wrong.
   `LAC-EV-006` catches only events after collection time, not all skew.
8. **Window dependence.** Coverage findings require an explicit window. Inferred
   windows limit retention/end claims.
9. **No legal admissibility claim.** Reports are decision support; chain of
   custody and tool validation are the examiner's responsibility.
10. **Locale.** Audit subcategory names vary; GUIDs are used where possible.
    Unknown GUIDs downgrade to `indeterminate`.
11. **Collector scope.** The collector exports selected channels and metadata;
    it does not acquire memory, disk images, or protected logs it cannot read.
12. **No claim verification.** Lacuna does not take an examiner's hypothesis and
    test it; that is future work and CAFE's domain.

---

## 16. References

- Microsoft, event 1102 (Security log cleared).
  https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102
- Microsoft, event 4719 (audit policy changed).
  https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4719
- Microsoft, event 4688 (process creation).
  https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
- Microsoft, `auditpol get`.
  https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get
- Microsoft, Sysmon.
  https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- Microsoft, PowerShell logging on Windows.
  https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows
- Microsoft, Auditing Constants (subcategory GUIDs).
  https://learn.microsoft.com/en-us/windows/win32/secauthz/auditing-constants
- Event 1100 (Event Log service shut down).
  https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1100
- Event 104 (non-Security log cleared).
  https://www.arden-security.com/windows-event-id/104
- MITRE ATT&CK T1070.001.
  https://attack.mitre.org/techniques/T1070/001/
- MITRE ATT&CK T1562.002.
  https://attack.mitre.org/techniques/T1562/002/
- CAFE, DFRWS APAC 2026.
  https://dfrws.org/presentation/cafe-a-claim-level-cross-artifact-verification-framework-for-assessing-the-reliability-of-windows-forensic-evidence-under-anti-forensic-manipulation
