# Lacuna evidence trust assessment — WS-01

## Contents

- [Bundle metadata](#bundle-metadata)
- [Summary](#summary)
- [Findings](#findings)
- [Source inventory](#source-inventory)
- [Expectations](#expectations)
- [Coverage](#coverage)
- [Method and limitations](#method-and-limitations)
- [Reproduction](#reproduction)

## Bundle metadata
- Bundle ID: clear-security-synthetic
- Manifest SHA-256: 75a60b07a1a72926079bbf98bccaf3022bae332ee8e7509325ad224f780f48fb
- Window: 2026-11-23T00:00:00Z .. 2026-11-30T00:00:00Z (explicit)
- Verified: yes

## Summary
- Source states: trusted 9, degraded 0, suppressed 1, unavailable 0
- Findings: critical 1, high 0, medium 0, low 0, info 0
- Top judgments:
  - critical: The Security event log was cleared at 2026-11-30T02:11:00+00:00. \(LAC-EV-001:1c3e85b591ca\)
- Blind capabilities: process\_execution, powershell\_execution, service\_installation, file\_creation

## Findings
### LAC-EV-001:1c3e85b591ca — Security or system event log was cleared
- Severity: critical
- Confidence: high
- Summary: The Security event log was cleared at 2026-11-30T02:11:00+00:00.
- Why it matters: A cleared log cannot support conclusions about the period it covered.

| Kind | Source | Reference | Time | Label | Excerpt |
|---|---|---|---|---|---|
| event | evtx-security | event\_record\_id:2 | 2026-11-30T02:11:00Z | Security 1102 log cleared |  |

Alternatives:
- Authorized log maintenance.
- A backup or management script cleared logs.

Recommendations:
- Collect the same window from WEF, SIEM, EDR, or a backup.
- ATT&CK: T1070.001

## Source inventory

| Source | Kind | Channel | State | Reasons | Events | First | Last | Parse errors |
|---|---|---|---|---|---:|---|---|---:|
| auditpol | auditpol\_csv |  | trusted |  | 0 |  |  | 0 |
| channels | channels\_json |  | trusted |  | 0 |  |  | 0 |
| evtx-powershell | evtx\_xml | Microsoft-Windows-PowerShell/Operational | trusted |  | 1 | 2026-11-30T02:00:00Z | 2026-11-30T02:00:00Z | 0 |
| evtx-security | evtx\_xml | Security | suppressed | clear\_event:1102 | 2 | 2026-11-30T01:59:00Z | 2026-11-30T02:11:00Z | 0 |
| evtx-sysmon | evtx\_xml | Microsoft-Windows-Sysmon/Operational | trusted |  | 1 | 2026-11-30T02:00:00Z | 2026-11-30T02:00:00Z | 0 |
| evtx-system | evtx\_xml | System | trusted |  | 1 | 2026-11-30T02:00:00Z | 2026-11-30T02:00:00Z | 0 |
| host | host\_json |  | trusted |  | 0 |  |  | 0 |
| interop-events | jsonl\_events |  | trusted |  | 1 | 2026-11-30T02:00:00Z | 2026-11-30T02:00:00Z | 0 |
| prefetch | file\_listing\_json |  | trusted |  | 0 |  |  | 0 |
| registry | reg\_text |  | trusted |  | 0 |  |  | 0 |

## Expectations

| ID | Status | Expected | Found | Reason | Finding IDs |
|---|---|---|---|---|---|
| EXP-PROC-4688 | not\_applicable | applicable facts | conditions not met | applies\_when is false |  |
| EXP-PS-4104-WINPS | not\_applicable | applicable facts | conditions not met | applies\_when is false |  |
| EXP-PS-4104-CORE | not\_applicable | applicable facts | conditions not met | applies\_when is false |  |
| EXP-SYSMON-1 | not\_applicable | applicable facts | conditions not met | applies\_when is false |  |
| EXP-SEC-RETENTION | not\_applicable | applicable facts | conditions not met | applies\_when is false |  |
| EXP-SEC-END | not\_applicable | applicable facts | conditions not met | applies\_when is false |  |
| EXP-SYS-END | not\_applicable | applicable facts | conditions not met | applies\_when is false |  |
| EXP-AUDIT-PROC | not\_applicable | applicable facts | conditions not met | applies\_when is false |  |
| EXP-COLLECT-SECURITY | satisfied | expected evidence | all required sources present | required sources found |  |
| EXP-COLLECT-CONFIG | satisfied | expected evidence | all required sources present | required sources found |  |

## Coverage

| Capability | State | Sources | Limits |
|---|---|---|---|
| process\_execution | blind | evtx-security; evtx-sysmon; prefetch | LAC-EV-001:1c3e85b591ca |
| powershell\_execution | blind | evtx-powershell |  |
| logon\_activity | partial | evtx-security | LAC-EV-001:1c3e85b591ca |
| service\_installation | blind | evtx-system; evtx-security |  |
| log\_integrity | observed | evtx-security; evtx-system | LAC-EV-001:1c3e85b591ca |
| file\_creation | blind | evtx-sysmon |  |

## Method and limitations
- Tool: lacuna 1.0.0
- Catalog: 1 (SHA-256 5136af027f26a3ab011085b3fb92a349dbcfbfad7456c16788aaa186a19fc2dd)
- Limits: max\_events\_total=1000000; max\_source\_bytes=536870912
- Heuristic rules; see the Domain model and limitations in the Lacuna handbook \(§15\).

## Reproduction

```bash
lacuna analyze <bundle> -o out --now 2026-11-30T12:00:00Z
```
