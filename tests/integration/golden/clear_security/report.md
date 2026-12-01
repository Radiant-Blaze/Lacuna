# Lacuna evidence trust assessment — WS-01

## Bundle metadata
- Bundle ID: clear-security-synthetic
- Manifest SHA-256: 75a60b07a1a72926079bbf98bccaf3022bae332ee8e7509325ad224f780f48fb
- Window: 2026-11-23T00:00:00Z .. 2026-11-30T00:00:00Z (explicit)
- Verified: yes

## Summary
- Source states: trusted 9, degraded 0, suppressed 1, unavailable 0
- Findings: critical 1, high 0, medium 0, low 0, info 0
- Top judgments:
  - critical: The Security event log was cleared at 2026-11-30T02:11:00+00:00. (LAC-EV-001:1c3e85b591ca)
- Blind capabilities: process_execution, powershell_execution, service_installation, file_creation

## Findings
### LAC-EV-001:1c3e85b591ca — Security or system event log was cleared
- Severity: critical
- Confidence: high
- Summary: The Security event log was cleared at 2026-11-30T02:11:00+00:00.
- Why it matters: A cleared log cannot support conclusions about the period it covered.

| Kind | Source | Reference | Time | Label | Excerpt |
|---|---|---|---|---|---|
| event | evtx-security | event_record_id:2 | 2026-11-30T02:11:00Z | Security 1102 log cleared |  |

Alternatives:
- Authorized log maintenance.
- A backup or management script cleared logs.

Recommendations:
- Collect the same window from WEF, SIEM, EDR, or a backup.
- ATT&CK: T1070.001

## Source inventory

| Source | Kind | Channel | State | Reasons | Events | First | Last | Parse errors |
|---|---|---|---|---|---:|---|---|---:|
| auditpol | auditpol_csv |  | trusted |  | 0 |  |  | 0 |
| channels | channels_json |  | trusted |  | 0 |  |  | 0 |
| evtx-powershell | evtx_xml | Microsoft-Windows-PowerShell/Operational | trusted |  | 1 | 2026-11-30T02:00:00Z | 2026-11-30T02:00:00Z | 0 |
| evtx-security | evtx_xml | Security | suppressed | clear_event:1102 | 2 | 2026-11-30T01:59:00Z | 2026-11-30T02:11:00Z | 0 |
| evtx-sysmon | evtx_xml | Microsoft-Windows-Sysmon/Operational | trusted |  | 1 | 2026-11-30T02:00:00Z | 2026-11-30T02:00:00Z | 0 |
| evtx-system | evtx_xml | System | trusted |  | 1 | 2026-11-30T02:00:00Z | 2026-11-30T02:00:00Z | 0 |
| host | host_json |  | trusted |  | 0 |  |  | 0 |
| interop-events | jsonl_events |  | trusted |  | 1 | 2026-11-30T02:00:00Z | 2026-11-30T02:00:00Z | 0 |
| prefetch | file_listing_json |  | trusted |  | 0 |  |  | 0 |
| registry | reg_text |  | trusted |  | 0 |  |  | 0 |

## Expectations

| ID | Status | Expected | Found | Reason |
|---|---|---|---|---|
| EXP-PROC-4688 | not_applicable | applicable facts | conditions not met | applies_when is false |
| EXP-PS-4104-WINPS | not_applicable | applicable facts | conditions not met | applies_when is false |
| EXP-PS-4104-CORE | not_applicable | applicable facts | conditions not met | applies_when is false |
| EXP-SYSMON-1 | not_applicable | applicable facts | conditions not met | applies_when is false |
| EXP-SEC-RETENTION | not_applicable | applicable facts | conditions not met | applies_when is false |
| EXP-SEC-END | not_applicable | applicable facts | conditions not met | applies_when is false |
| EXP-SYS-END | not_applicable | applicable facts | conditions not met | applies_when is false |
| EXP-AUDIT-PROC | not_applicable | applicable facts | conditions not met | applies_when is false |
| EXP-COLLECT-SECURITY | satisfied | expected evidence | all required sources present | required sources found |
| EXP-COLLECT-CONFIG | satisfied | expected evidence | all required sources present | required sources found |

## Coverage

| Capability | State | Sources | Limits |
|---|---|---|---|
| process_execution | blind | evtx-security; evtx-sysmon; prefetch | LAC-EV-001:1c3e85b591ca |
| powershell_execution | blind | evtx-powershell |  |
| logon_activity | partial | evtx-security | LAC-EV-001:1c3e85b591ca |
| service_installation | blind | evtx-system; evtx-security |  |
| log_integrity | observed | evtx-security; evtx-system | LAC-EV-001:1c3e85b591ca |
| file_creation | blind | evtx-sysmon |  |

## Method and limitations
- Tool: lacuna 0.1.0
- Catalog: 1 (SHA-256 5136af027f26a3ab011085b3fb92a349dbcfbfad7456c16788aaa186a19fc2dd)
- Limits: max_events_total=1000000; max_source_bytes=536870912
- Heuristic rules; see docs/02-domain.md §15.

## Reproduction

```bash
lacuna analyze <bundle> -o out --now 2026-11-30T12:00:00Z
```
