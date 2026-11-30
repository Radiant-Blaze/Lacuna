# 05 — Findings, Language, and Report Schema

**Status:** frozen for v0.1. Finding IDs and meanings are interfaces.
**Companion:** `docs/02-domain.md` defines the reasoning; this document defines
the output.

---

## 1. Rules

1. Every finding has at least one evidence reference.
2. Every finding states what it does **not** establish and at least one benign
   alternative when one exists.
3. Severity is investigation impact, not attacker severity.
4. Confidence follows `docs/02-domain.md` §11. Absence-based findings are at most
   `medium` unless a source was directly disabled with no other explanation.
5. Instance IDs are deterministic. The same bundle + `--now` + catalog produces
   the same ID.
6. A finding never asserts compromise, intent, or attribution.
7. A finding never says "only" unless the bundle proves it.
8. Evidence excerpts are sanitized and capped at 300 characters.
9. Findings are sorted: severity desc, confidence desc, finding ID asc, earliest
   evidence asc, instance ID asc.
10. Per-type cap: 50 instances. Global cap: 500 findings.

---

## 2. Severity and confidence

### 2.1 Severity

| Value | Meaning |
|---|---|
| `critical` | Core evidence is destroyed or unverifiable; conclusions spanning it are unsafe. |
| `high` | A major capability is blind or a required source is missing for the window. |
| `medium` | Partial degradation, ambiguity, or readiness issue inside the window. |
| `low` | Hygiene/readiness outside the window; minor parsing issue. |
| `info` | Observation with no trust impact. |

### 2.2 Confidence

| Value | Meaning |
|---|---|
| `high` | Direct, specific evidence from an intact source; no unresolved benign explanation fits all facts. |
| `medium` | Direct evidence with a plausible benign explanation, or a single-source inference, or point-in-time configuration. |
| `low` | Inference from absence/timing, weak artifact, conflicting sources, or clock uncertainty. |

`indeterminate` is an expectation status, not a finding confidence.

---

## 3. Finding object

JSON shape inside `report.json`:

```json
{
  "instance_id": "LAC-EV-001:9c1f4a2b7d10",
  "finding_id": "LAC-EV-001",
  "title": "Security event log was cleared",
  "category": "integrity",
  "severity": "critical",
  "confidence": "high",
  "summary": "The Security event log was cleared at 2026-11-29T02:11:07Z by WS-01\\analyst (event 1102). ...",
  "why_it_matters": "A cleared log cannot support conclusions about the period it covered. ...",
  "evidence": [
    {
      "kind": "event",
      "source_id": "evtx-security",
      "ref": "2f9c1d0e8a7b6c5d",
      "timestamp_utc": "2026-11-29T02:11:07Z",
      "label": "Security 1102 (log cleared)",
      "excerpt": "SubjectUserName=analyst; SubjectDomainName=WS-01"
    }
  ],
  "facts": {
    "channel": "Security",
    "previous_event_utc": "2026-11-29T02:10:58Z",
    "next_event_utc": "2026-11-29T02:15:01Z",
    "gap_seconds": "243"
  },
  "alternatives": [
    "Authorized log maintenance or retention action.",
    "A backup or management script that clears logs.",
    "The clear may be unrelated to the activity under investigation."
  ],
  "recommendations": [
    "Collect the same window from WEF, SIEM, or EDR before relying on local Security events.",
    "Preserve the bundle and record the collection chain.",
    "Check 1102 subject details and nearby administrative activity."
  ],
  "attack": ["T1070.001"],
  "references": [
    "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102"
  ],
  "affected_sources": ["evtx-security"],
  "affected_capabilities": ["log_integrity", "process_execution", "logon_activity"],
  "trust_effect": "suppressed",
  "dedupe_key": "Security:clear:2026-11-29T02:11:07Z",
  "earliest_evidence_utc": "2026-11-29T02:11:07Z"
}
```

Required fields: all of the above. `facts` values are strings (format numbers
and datetimes before serialization). `attack` may be empty. `references` may be
empty but should cite Microsoft/ATT&CK where applicable.

`instance_id = f"{finding_id}:{sha256(f'{finding_id}\x1f{dedupe_key}').hexdigest()[:12]}"`.

---

## 4. Finding catalog

### LAC-EV-001 — Security or system event log was cleared

| Field | Value |
|---|---|
| Category | `integrity` |
| Default severity | `critical` for Security/System; `high` for other channels |
| Default confidence | `high` |
| Trust effect | `suppressed` for the affected channel |
| ATT&CK | `T1070.001` |
| Dedupe key | `"{channel}:clear:{timestamp}"` |

**Triggers**

- Security event `1102` → affected channel `Security`.
- System event `104` → parse payload for the cleared channel. If it names
  `System`, affect System. If it names another collected channel, affect that
  channel. If unknown, report a non-Security clear; do not suppress System.
- One finding per clear event/channel.

**Evidence**

- The clear event (required).
- Subject user/domain if present.
- Nearest retained event before and after, if any.
- Gap duration between them.

**Summary template**

> The {channel} event log was cleared at {time} UTC{by_clause} (event {code}).
> {span_clause}

`span_clause`: "The nearest retained event before the clear is at {prev}; the
first after is at {next}." or "No earlier retained events are available in this
bundle."

**Why it matters**

> A cleared log cannot support conclusions about the period it covered. This
> finding establishes that a clear occurred; it does not establish who was
> responsible or why.

**Alternatives (always include)**

- Authorized log maintenance or retention action.
- A backup or management script that clears logs.
- The clear may be unrelated to the activity under investigation.

**Recommendations**

- Collect the same window from WEF, SIEM, EDR, or a backup before relying on
  local Security/System events.
- Preserve the bundle and record the collection chain.
- Review 1102/104 subject details and nearby administrative activity.

**Do not**

- Call the host compromised.
- Claim an attacker cleared the log.
- Emit `LAC-EV-005` for the same channel when the clear explains the span.

---

### LAC-EV-002 — Audit policy was weakened or disabled

| Field | Value |
|---|---|
| Category | `configuration` |
| Default severity | `high` |
| Default confidence | `high` for 4719 with GUID; `medium` for current-state only |
| Trust effect | `degraded`; affected capability `process_execution` and/or `logon_activity` |
| ATT&CK | `T1562.002` |
| Dedupe key | `"audit:{subcategory_guid}"` |

**Triggers**

- Security `4719` where `SubcategoryGuid` is a known auditing subcategory and
  `AuditPolicyChanges` contains `Success removed` or `Failure removed`.
- Process Creation auditing is disabled at collection time, Sysmon is not
  running, and Prefetch shows executions in the window (`EXP-AUDIT-PROC`).
- Multiple changes for the same subcategory merge into one finding with all
  evidence.

**Evidence**

- Each 4719 event (required for the change trigger).
- Audit policy fact (`config.audit.process_creation` / `.logon`) and its source.
- Prefetch artifact(s) for the readiness trigger.
- Subcategory name/GUID.

**Summary template**

> Audit policy for {subcategory} was weakened at {time} UTC: {changes}. The
> current policy reports {current}. {impact}

**Why it matters**

> If process-creation or logon auditing is disabled, the Security log cannot
> show the affected activity even when the log itself is intact.

**Alternatives**

- Planned audit policy change, GPO refresh, hardening, or test.
- The current snapshot may differ from the policy during the window.
- The subcategory may have been intentionally disabled for performance.

**Recommendations**

- Compare with the GPO baseline and change history.
- Collect 4719 history around the change.
- Enable the subcategory and re-collect if authorized.
- Use Sysmon/EDR to corroborate the affected capability.

**Do not**

- Assert the change was unauthorized.
- Treat a 4719 that only adds auditing as weakening (it is not this finding).

---

### LAC-EV-003 — Event Log service was interrupted

| Field | Value |
|---|---|
| Category | `integrity` |
| Default severity | `high` if a gap follows; `medium` otherwise |
| Default confidence | `high` with a gap; `medium` for a normal shutdown pattern |
| Trust effect | `suppressed` if a gap follows, otherwise `degraded` |
| ATT&CK | `T1562.002` |
| Dedupe key | `"eventlog:{state}:{timestamp}"` |

**Triggers**

- Security `1100` (Event Log service shut down).
- System `6006` (service stopped) / `6005` (started).
- System `7036`/`7040` for service name `EventLog` or `Windows Event Log`.
- A 1100/6006 followed by 6005 within 10 minutes is consistent with a normal
  restart; say so and lower confidence.

**Evidence**

- Service event(s).
- Nearest events before/after and the gap.
- The 6005 restart event if present.

**Summary template**

> The Windows Event Log service was {stopped|restarted} at {time} UTC (event
> {code}). {gap_clause}

**Why it matters**

> Events are not written while the service is stopped. A gap around the
> interruption is expected and must not be read as inactivity.

**Alternatives**

- Normal shutdown, restart, Windows Update, or crash.
- Planned service maintenance.

**Recommendations**

- Collect System and Security around the interruption from another source.
- Check uptime/boot events and maintenance records.
- Treat the interval as a coverage gap.

---

### LAC-EV-004 — Unexplained telemetry gap

| Field | Value |
|---|---|
| Category | `coverage` |
| Default severity | `medium`; `high` if duration ≥ 24 h and witnesses ≥ 10 |
| Default confidence | `medium`; `low` if clock anomalies affect the source |
| Trust effect | `degraded` |
| ATT&CK | `T1070` |
| Dedupe key | `"{source_id}:gap:{start}:{end}"` |

**Triggers**

- Algorithm in `docs/02-domain.md` §6.
- At least 10 events in the source, gap ≥ 6 h, gap ≥ 10× median inter-event
  delta, and at least one event from another continuity source inside the gap.
- No suppression event at either edge.

**Evidence**

- Boundary events (last before, first after).
- Up to 3 witness events from other sources inside the gap.
- Facts: duration, median delta, witness count.

**Summary template**

> No {channel} events were recorded between {start} and {end} UTC ({duration}),
> while {witness_source} recorded {n} events in the same interval. {median_clause}
> The cause is not established by the available evidence.

**Why it matters**

> A quiet channel during host activity is either a workload artifact or a
> telemetry loss. This finding marks the interval as not safely interpretable
> from this source alone.

**Alternatives**

- Idle host, low activity, workload change, or scheduled downtime.
- Log rotation or a collection query that excluded the interval.
- Clock skew that shifts the apparent gap.

**Recommendations**

- Compare with EDR, network, and other host sources for the interval.
- Check channel state, service events, and audit policy around the gap.
- Collect the interval from WEF/SIEM if available.

---

### LAC-EV-005 — Evidence does not cover the investigation window

| Field | Value |
|---|---|
| Category | `coverage` |
| Default severity | `high` if the missing span ≥ 24 h; otherwise `medium` |
| Default confidence | `medium` |
| Trust effect | `degraded` |
| ATT&CK | `T1070` |
| Dedupe key | `"{source_id}:span:{start|end}"` |

**Triggers**

- `EXP-SEC-RETENTION`, `EXP-SEC-END`, or `EXP-SYS-END` is unsatisfied.
- Another source shows activity at least 1 h before the source's first event or
  after its last event.
- The source is present and not suppressed.

**Evidence**

- Source first/last event.
- Earliest/latest witness event from another source.
- Facts: gap duration, witness source(s).

**Summary template**

> {Source} evidence {starts|ends} at {time} UTC, {gap} {after|before} the
> {earliest|latest} host activity at {witness_time} UTC. {n} events from other
> sources fall outside this source's span.

**Why it matters**

> Conclusions that depend on this source for the missing span are not supported.
> The cause may be retention, collection scope, or source configuration; the
> bundle does not decide.

**Alternatives**

- Log rotation, retention policy, delayed collection, or a source not needed for
  that period.
- The other source's event may not imply a matching event in this source.

**Recommendations**

- Collect the missing period from backups, WEF, SIEM, or EDR.
- Check channel retention and collection query.
- Record the limitation in the investigation notes.

---

### LAC-EV-006 — Event timestamps are inconsistent with collection time

| Field | Value |
|---|---|
| Category | `integrity` |
| Default severity | `medium` if > 1 h future; `low` if 5 min–1 h |
| Default confidence | `high` if > 1 h; `medium` otherwise |
| Trust effect | `degraded` |
| ATT&CK | `T1070.006` |
| Dedupe key | `"{source_id}:clock"` |

**Triggers**

- Event `timestamp_utc > collected_utc + 300 s` (or bundle `created_utc` if the
  source has no collected time).
- One finding per source; count and up to 5 examples.

**Evidence**

- Anomalous event(s).
- Collection time.
- Facts: count, max offset.

**Summary template**

> {n} {source} events have timestamps after collection time; the largest offset
> is {offset}. Example: {example_time} UTC (event {code}).

**Why it matters**

> Time ordering and gap calculations are unreliable when the host or collector
> clock is wrong. This finding does not prove timestomping.

**Alternatives**

- VM snapshot/restore, clock skew, collector clock, timezone bug.
- Timestamp manipulation.

**Recommendations**

- Compare with an independent clock (NTP, domain controller, EDR).
- Check VM snapshot/restore time and timezone configuration.
- Treat ordering as uncertain until resolved.

---

### LAC-EV-007 — Process creation telemetry is missing

| Field | Value |
|---|---|
| Category | `coverage` |
| Default severity | `high` |
| Default confidence | `medium` |
| Trust effect | `degraded`; capability `process_execution` |
| ATT&CK | `T1059` |
| Dedupe key | `"security:4688"` |

**Triggers**

- `EXP-PROC-4688` unsatisfied: Process Creation auditing is enabled, Sysmon
  observed ≥ 1 process creation, Security is present/available/not suppressed,
  and Security has zero 4688 events in the window.

**Evidence**

- Up to 5 Sysmon 1 events (execution witness).
- Security source stats (0 4688, event span).
- Audit policy fact.

**Summary template**

> Process Creation auditing is enabled and {n} Sysmon process-creation events were
> found, but the Security log contains no 4688 events in the window. Process
> creation may be unaudited, filtered, or not collected.

**Why it matters**

> Security process telemetry is a primary source for command-line and parent
> process context. Its absence limits what can be concluded from Security alone.

**Alternatives**

- The audit subcategory changed mid-window.
- A filter or collection query excluded 4688.
- Sysmon captured processes that 4688 does not (short-lived/system).
- Security source is partially parsed (check `LAC-EV-013`).

**Recommendations**

- Verify `auditpol` and GPO for Process Creation.
- Check 4719 around the window.
- Collect EDR process telemetry and Sysmon command lines.
- Re-collect Security with the correct query.

---

### LAC-EV-008 — PowerShell script block telemetry is missing

| Field | Value |
|---|---|
| Category | `coverage` |
| Default severity | `medium` |
| Default confidence | `medium` |
| Trust effect | `degraded`; capability `powershell_execution` |
| ATT&CK | `T1059.001` |
| Dedupe key | `"powershell:4104:{winps|core}"` |

**Triggers**

- `EXP-PS-4104-WINPS` or `EXP-PS-4104-CORE` unsatisfied:
  - logging enabled for that variant,
  - ≥ 1 invocation of `powershell.exe` or `pwsh.exe`,
  - the corresponding operational channel is present with zero 4104 events, or
    absent while logging is enabled (`missing_source: unsatisfied`).

**Evidence**

- Up to 5 matching execution events.
- Logging fact and channel state.
- Channel source stats.

**Summary template**

> {Windows PowerShell|PowerShell Core} script block logging is enabled and {n}
> {powershell.exe|pwsh.exe} executions were found, but no event 4104 was found in
> {channel}.

**Why it matters**

> Script block logging is the main source of PowerShell content. Its absence
> limits visibility into scripts even when process creation is intact.

**Alternatives**

- Logging was enabled after the session started.
- Protected Event Logging or channel configuration prevents collection.
- The execution did not process a script block.
- The operational channel was disabled or not collected.

**Recommendations**

- Verify the logging policy in both PowerShell registry roots.
- Check channel state and 4104 in both operational channels.
- Collect EDR command lines and PowerShell transcription if enabled.
- Re-collect after enabling logging.

---

### LAC-EV-009 — Sysmon telemetry was interrupted or disabled

| Field | Value |
|---|---|
| Category | `coverage` |
| Default severity | `high` if the service stopped; `medium` for config/missing process events |
| Default confidence | `high` for service stop; `low` for missing event 1 |
| Trust effect | `suppressed` if stopped; otherwise `degraded` |
| ATT&CK | `T1562.001` |
| Dedupe key | `"sysmon:{service|config|process-gap}"` |

**Triggers**

- Sysmon `4` reports a service state change to stopped.
- Host JSON says the Sysmon service is stopped/absent while the channel has
  events or the host otherwise expects Sysmon.
- System `7036`/`7040` for a service name starting with `Sysmon`.
- Sysmon `16` configuration changed.
- `EXP-SYSMON-1` unsatisfied: Sysmon is running, the channel is enabled, other
  Sysmon event types exist, 4688 shows executions, but no event 1 exists.

**Evidence**

- Sysmon 4/16 or service events.
- Service state fact.
- 4688 execution examples for the process-gap trigger.
- Sysmon event counts by type.

**Summary template**

> Sysmon telemetry was {stopped|reconfigured|missing process events}: {reason}.
> {n} 4688 events and {m} other Sysmon events are present in the window.

**Why it matters**

> Sysmon supplies process, file, registry, and network context that Security
> logs may not. An interruption or filter changes what the source can support.

**Alternatives**

- Benign configuration update or uninstall.
- Service failure or upgrade.
- Sysmon configuration intentionally excludes Event ID 1.
- A collector query/export issue.

**Recommendations**

- Export the current Sysmon configuration (`sysmon64 -c`) and compare.
- Check service events around the change.
- Collect EDR telemetry for the affected interval.
- Reinstall/reconfigure only with authorization.

---

### LAC-EV-010 — Execution evidence disagrees across sources

| Field | Value |
|---|---|
| Category | `corroboration` |
| Default severity | `medium` |
| Default confidence | `medium` |
| Trust effect | `degraded` for both sources; capability `process_execution` |
| ATT&CK | `T1059` |
| Dedupe key | `"execution-mismatch:security-sysmon"` |

**Triggers**

- ≥ 3 Sysmon 1 executions have no matching Security 4688 event within ±120 s
  (same image basename; same user when both present).
- Security is present, not suppressed, Process Creation auditing is enabled,
  and at least one 4688 event exists (if 4688 is zero, `LAC-EV-007` explains the
  gap and 010 must not fire).
- Algorithm in `docs/02-domain.md` §8.

**Evidence**

- Up to 5 unmatched Sysmon events.
- Facts: matched/unmatched counts, tolerance.
- Audit policy fact.

**Summary template**

> {n} Sysmon process-creation events have no matching Security 4688 event within
> ±{tolerance} s. {matched} executions matched; Process Creation auditing is
> enabled.

**Why it matters**

> Two independent process sources should broadly agree. Disagreement means at
> least one is incomplete for the window, or the comparison is confounded.

**Alternatives**

- Clock skew between sources.
- PID reuse or image-name normalization.
- Short-lived processes captured by only one source.
- Filtering or partial parsing.

**Recommendations**

- Compare command lines and PIDs for the unmatched events.
- Check source clocks and collection windows.
- Collect EDR telemetry as a third witness.
- Review audit policy and Sysmon configuration.

---

### LAC-EV-011 — Expected evidence source was not collected

| Field | Value |
|---|---|
| Category | `collection` |
| Default severity | `high` for Security/System; `medium` for config; `low` for optional |
| Default confidence | `high` |
| Trust effect | `unavailable` for the missing source |
| ATT&CK | — (collection issue; no technique claim) |
| Dedupe key | `"missing:{source_id_or_kind}"` |

**Triggers**

- Manifest `collection.missing` entry.
- `EXP-COLLECT-SECURITY` or `EXP-COLLECT-CONFIG` unsatisfied.
- A required source kind is absent from `sources` without a parse/integrity
  explanation.
- A configured optional source is absent or empty without a `collection.missing`
  entry: Sysmon service is running, 4688 shows executions, the channel snapshot
  does not say disabled, and `evtx-sysmon` is absent or has zero usable events
  (medium). PowerShell logging is covered by `008`, not duplicated here.

**Evidence**

- Missing entry (required if present) or source-presence fact.
- Impact on expectations/capabilities.

**Summary template**

> The bundle does not contain {source}. {impact} This is a collection gap; it
> does not show that the source was disabled on the host.

**Why it matters**

> Missing evidence limits the investigation regardless of host state. The report
> must distinguish "not collected" from "disabled" and "cleared".

**Alternatives**

- Not requested, not applicable to the host, or access denied.
- The channel does not exist on this build.
- The source was collected but not included in the bundle.

**Recommendations**

- Re-collect with elevation and the documented channel list.
- Collect from WEF/SIEM/EDR if local access is unavailable.
- Document the gap in the case notes.

---

### LAC-EV-012 — Evidence channel is disabled or undersized

| Field | Value |
|---|---|
| Category | `configuration` |
| Default severity | `medium` if disabled; `low` if undersized |
| Default confidence | `high` |
| Trust effect | `degraded` (disabled); `degraded` (undersized, low) |
| ATT&CK | `T1562.002` if disabled, else `T1562.001` |
| Dedupe key | `"readiness:{channel}:{disabled|undersized}"` |

**Triggers**

- Channels JSON says a relevant channel is disabled at collection time:
  Security, System, Sysmon/Operational, Microsoft-Windows-PowerShell/Operational,
  PowerShellCore/Operational, Defender/Operational.
- Security or System `maximum_size_bytes < 20 MiB`.

**Evidence**

- Channel state fact/source.
- Observed record count and last write time.

**Summary template**

> At collection time, {channel} was {disabled|undersized} ({detail}).

**Why it matters**

> A disabled or small channel may not retain the evidence needed for the
> investigation. This is a current-state readiness finding, not proof of
> historical suppression.

**Alternatives**

- Deliberate policy, resource constraints, or a test host.
- The state changed after the incident window.

**Recommendations**

- Review the channel's GPO/configuration and retention.
- Enable the channel and increase the maximum size if authorized.
- Do not infer historical state from this snapshot.

---

### LAC-EV-013 — Evidence source could not be parsed

| Field | Value |
|---|---|
| Category | `collection` |
| Default severity | `high` for Security/System; `medium` otherwise |
| Default confidence | `high` |
| Trust effect | `unavailable` if zero events; `degraded` if partial |
| ATT&CK | — |
| Dedupe key | `"parse:{source_id}"` |

**Triggers**

- Parser raises an exception.
- A non-empty file yields zero events.
- Records are skipped (malformed timestamp/row/JSON) and `parse_errors > 0`.
- Encoding/decoding failure.
- Event/field caps are exceeded.

**Evidence**

- Source path (relative), parser kind.
- Error/warning code and a short sanitized message.
- Skipped count and recovered event count.
- First raw reference (no raw content beyond a short excerpt).

**Summary template**

> {source} could not be fully parsed: {error}. {skipped} records were skipped;
> {n} events were recovered.

**Why it matters**

> A partial or missing source changes the trust assessment. The report must not
> treat a parser failure as a clean source.

**Alternatives**

- Truncated export, wrong encoding, unsupported event version, collector bug.
- Disk/transfer corruption.

**Recommendations**

- Re-export the source with the documented command.
- Validate the file independently (XML/JSON parser, hash).
- Check the collector log and bundle integrity.

---

### LAC-EV-014 — Bundle integrity verification failed

| Field | Value |
|---|---|
| Category | `integrity` |
| Default severity | `critical` |
| Default confidence | `high` |
| Trust effect | `unavailable` for the affected source; bundle-level warning |
| ATT&CK | — |
| Dedupe key | `"integrity:{source_id}:{code}"` |

**Triggers**

- Hash mismatch, size mismatch, missing listed file, path escape, symlink,
  duplicate source ID, invalid manifest, or unsupported schema.
- `verify` exits 3. `analyze` refuses unless `--allow-unverified`; with that
  flag, emit this finding and continue with verified sources.

**Evidence**

- Integrity issue code.
- Expected vs actual hash/size.
- Relative path.

**Summary template**

> {source or bundle} failed integrity verification: {issue}. Analysis of this
> source is not supported.

**Why it matters**

> An unverified source cannot be trusted in the report. Integrity failures may be
> transfer errors or deliberate modification; the mechanism is not established.

**Alternatives**

- Transfer corruption, partial copy, wrong manifest, or bundle version mismatch.
- Deliberate modification.

**Recommendations**

- Re-collect and compare hashes through an independent channel.
- Do not rely on the unverified source.
- Record the failure in the case notes.

---

## 5. Expectation-to-finding map

| Expectation | Finding | Notes |
|---|---|---|
| `EXP-PROC-4688` | `LAC-EV-007` | Unsatisfied only |
| `EXP-PS-4104-WINPS` | `LAC-EV-008` | Unsatisfied only |
| `EXP-PS-4104-CORE` | `LAC-EV-008` | Unsatisfied only |
| `EXP-SYSMON-1` | `LAC-EV-009` | Unsatisfied only |
| `EXP-SEC-RETENTION` | `LAC-EV-005` | Unsatisfied only |
| `EXP-SEC-END` | `LAC-EV-005` | Unsatisfied only |
| `EXP-SYS-END` | `LAC-EV-005` | Unsatisfied only |
| `EXP-AUDIT-PROC` | `LAC-EV-002` | Unsatisfied only |
| `EXP-COLLECT-SECURITY` | `LAC-EV-011` | Unsatisfied only |
| `EXP-COLLECT-CONFIG` | `LAC-EV-011` | Unsatisfied only |

`indeterminate` expectations never emit findings. `satisfied`/`not_applicable`
are reported for transparency.

---

## 6. Report JSON schema

`report.json` is UTF-8, sorted keys, indent 2, trailing newline. Top-level shape:

```json
{
  "schema": "lacuna.report/1",
  "tool": {"name": "lacuna", "version": "0.1.0"},
  "generated_utc": "2026-11-30T12:00:00Z",
  "bundle": {
    "id": "01JQ8Z...",
    "manifest_sha256": "…",
    "verified": true,
    "window": {
      "start_utc": "2026-11-23T00:00:00Z",
      "end_utc": "2026-11-30T00:00:00Z",
      "explicit": true
    },
    "host": {"name": "WS-01", "os_name": "Windows 11 Pro", "build": "22631.4460"}
  },
  "summary": {
    "sources_total": 8,
    "sources_by_state": {"trusted": 5, "degraded": 1, "suppressed": 1, "unavailable": 1},
    "findings_total": 3,
    "findings_by_severity": {"critical": 1, "high": 2, "medium": 0, "low": 0, "info": 0},
    "blind_capabilities": ["process_execution"],
    "top_judgments": [
      "critical: Security event log was cleared at 2026-11-29T02:11:07Z (LAC-EV-001:…)"
    ]
  },
  "sources": [
    {
      "source_id": "evtx-security",
      "kind": "evtx_xml",
      "channel": "Security",
      "state": "suppressed",
      "reasons": ["clear_event:1102"],
      "events": 1200,
      "first_utc": "2026-11-23T00:00:01Z",
      "last_utc": "2026-11-29T02:11:07Z",
      "parse_errors": 0
    }
  ],
  "findings": [ /* objects from §3 */ ],
  "expectations": [
    {
      "id": "EXP-PROC-4688",
      "title": "Process creation auditing yields 4688 for observed executions",
      "status": "unsatisfied",
      "reason": "Security has 0 matching events; Sysmon has 42.",
      "expected": "Security 4688 >= 1 in window",
      "found": "0",
      "finding_instance_ids": ["LAC-EV-007:…"]
    }
  ],
  "coverage": [
    {
      "capability": "process_execution",
      "state": "blind",
      "sources": ["evtx-security", "evtx-sysmon"],
      "limits": ["LAC-EV-001:…"],
      "techniques": ["T1059"]
    }
  ],
  "method": {
    "catalog_version": "1",
    "catalog_sha256": "…",
    "options": {
      "gap_min_seconds": 21600,
      "gap_median_factor": 10.0,
      "retention_slack_seconds": 3600,
      "clock_future_tolerance_seconds": 300,
      "corroboration_tolerance_seconds": 120,
      "min_unmatched_executions": 3,
      "max_findings_per_type": 50
    },
    "limits": {"max_source_bytes": 536870912, "max_events_total": 1000000},
    "limitations": ["Heuristic rules; see docs/02-domain.md §15."]
  },
  "warnings": []
}
```

`sources_by_state` always includes all four states and
`findings_by_severity` always includes all five severities, with `0` for absent
values. This keeps the JSON schema stable for consumers. When the window cannot
be resolved, `bundle.window.start_utc` and `.end_utc` are `null` and
`.explicit` is `false`; expectations that need a window are `indeterminate`.

### 6.1 Source states and reason codes

`state` is one of `trusted`, `degraded`, `suppressed`, `unavailable`.
`reasons` uses stable codes:

- `clear_event:1102`, `clear_event:104`
- `audit_policy_weakened`
- `service_interruption`
- `gap`
- `retention_gap`, `end_gap`
- `clock_anomaly`
- `process_gap`
- `powershell_gap`
- `sysmon_interruption`
- `cross_source_disagreement`
- `not_collected`
- `parse_failure`
- `channel_disabled`, `channel_undersized`
- `no_events_with_host_activity`, `no_events_in_window`
- `integrity_failure`

A source may have multiple reasons. The state is the worst.

### 6.2 Expectation statuses

- `satisfied`: evidence exists or the fact comparison holds.
- `unsatisfied`: applies, evidence/condition absent; may emit a finding.
- `indeterminate`: required fact/source missing, or the source is suppressed;
  reason explains.
- `not_applicable`: the `applies_when` conditions are false.

### 6.3 Coverage states

- `observed`: at least one source provides the capability, no suppression.
- `partial`: the capability is provided but at least one relevant source is
  degraded/incomplete.
- `blind`: all expected sources are absent, suppressed, or empty despite activity.
- `not_collected`: no source for the capability was collected.

`limits` lists finding instance IDs that explain/limit the state.

### 6.4 Top judgments

Up to 3, derived deterministically from the sorted findings:

1. If findings exist, take the first up to 3 and format
   `"{severity}: {summary}"` truncated to 200 chars.
2. If no findings, emit exactly one:
   `"No evidence-trust findings were produced. This report does not establish that the host is clean."`
3. Never include a conclusion that is not in a finding.

### 6.5 Method and limits

`method` is required. It records the catalog version/hash, options, limits, and
the domain limitations. It does not include the analyst's bundle/output paths,
usernames from the analyst's machine, or environment variables. Host-internal
evidence paths (for example `C:\Windows\Prefetch\...`) may appear in evidence or
facts and must be escaped. Do not include wall-clock values other than
`generated_utc`.

---

## 7. Report rendering

### 7.1 Markdown

Required sections, in order:

1. `# Lacuna evidence trust assessment — {host}`
2. Bundle metadata: bundle id, manifest SHA-256, window, verified state.
3. `## Summary` — source states, finding counts, top judgments, blind
   capabilities.
4. `## Findings` — one subsection per finding with severity/confidence,
   summary, why it matters, evidence table, alternatives, recommendations,
   ATT&CK.
5. `## Source inventory` — table of source, kind, channel, state, reasons,
   events, first/last, parse errors.
6. `## Expectations` — table of ID, status, expected, found, reason.
7. `## Coverage` — table of capability, state, sources, limits.
8. `## Method and limitations` — options, limits, tool version, catalog hash,
   limitations.
9. `## Reproduction` — exact command with a relative output path and the
   `--now` value; no absolute local paths.

Markdown escaping: escape `|`, backticks, and control characters in table cells;
do not render raw HTML; wrap long values.

### 7.2 HTML

- One file, UTF-8, no JavaScript, no external fonts/images/styles/scripts.
- CSP meta:
  `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'`.
- Inline CSS only. Documentation links (`<a href="https://...">`) are allowed;
  they are not loaded automatically.
- Jinja2 autoescape for every dynamic value. No `|safe` on evidence.
- Accessible: `lang="en"`, table `<caption>`/`<th scope>`, headings in order,
  color is not the only state indicator.
- Print styles: white background, no shadows, page-break avoidance for findings.
- Sections mirror Markdown.
- A "Method and limitations" section is mandatory.
- Raw XML/JSON is never embedded; only short escaped excerpts.

### 7.3 Console

- Summary only. Files are the deliverable.
- Top 3 judgments, counts, and output paths.
- No color-only meaning; labels accompany color.
- Sanitize evidence strings (strip ANSI/control characters).
- If no findings: print "No trust findings." followed by "This does not establish
  that the host is clean."
- If `--fail-on` triggers: print a clear line and exit 10.

---

## 8. Language guide

Use:

- "The evidence shows …"
- "The source does not support …"
- "This finding establishes X; it does not establish Y."
- "A plausible alternative is …"
- "The cause is not established by the available evidence."
- "At collection time …"

Avoid:

- "attacker", "malicious", "compromised", "breach", "exfiltration"
- "proves", "confirms" (except direct factual checks like hash mismatch)
- "clearly", "obviously", "only"
- "IOC" for a gap or a config change
- "the host is clean" or "no evidence means no activity"

Every finding with an absence-based trigger must include at least one
alternative and one recommendation that would resolve the ambiguity.

---

## 9. Deduplication and caps

- Dedupe key is per finding type, defined in §4.
- Same `(finding_id, dedupe_key)` merges evidence, keeps max severity and
  confidence, and keeps the earliest evidence timestamp.
- Per-type cap 50; global cap 500. Keep by severity desc, confidence desc,
  earliest evidence asc, instance ID asc.
- Do not merge different finding IDs. Cause and effect may both appear; the
  report should make the relationship clear in prose.
- `LAC-EV-005` is suppressed for a source when `LAC-EV-001` or `LAC-EV-003`
  explains the span. `LAC-EV-007`/`008` are `indeterminate` when the expected
  source is suppressed.

---

## 10. Test obligations

For every finding ID:

1. A scenario that produces it with the expected severity/confidence.
2. A clean scenario that does not produce it.
3. A malformed/indeterminate scenario where it must not fire.
4. An evidence assertion: every finding has ≥ 1 ref; excerpts are ≤ 300 chars;
   HTML escapes `<script>`.
5. A determinism assertion: same `--now` → same instance IDs and bytes.

See `docs/07-testing.md` for the fixture matrix.
