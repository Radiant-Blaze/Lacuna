# 12 — Glossary

Terms are defined as Lacuna uses them, not as universal DFIR doctrine.

---

## Product terms

| Term | Meaning |
|---|---|
| **Lacuna** | The product: offline evidence-trust analysis for Windows DFIR bundles. |
| **Bundle** | Directory of evidence sources plus `manifest.json` with hashes, provenance, host, and window. |
| **Manifest** | `manifest.json`; schema `lacuna.bundle/1`. Lists sources, sizes, SHA-256, origin, collection time, host, window, and missing sources. |
| **Source** | One manifest-listed file and its parsed representation (e.g., `evtx-security`). |
| **Source kind** | Parser type: `evtx_xml`, `auditpol_csv`, `channels_json`, `host_json`, `file_listing_json`, `reg_text`, `jsonl_events`. |
| **Continuity source** | Event stream expected to be continuous when the host is active: Security, System, Sysmon, PowerShell Operational, PowerShellCore Operational. |
| **Event** | Normalized record with UTC time, source, channel, provider, event code, record ID, user, fields, raw reference. |
| **Artifact** | Metadata from a file listing; v0.1 uses Prefetch file metadata only. |
| **Fact** | Named typed value derived from a source or computation (`config.audit.process_creation`, `activity.executions_sysmon`). |
| **Expectation** | Declarative rule testing whether required evidence exists or a fact comparison holds. Status: satisfied, unsatisfied, indeterminate, not applicable. |
| **Finding** | Evidence-linked conclusion with ID, severity, confidence, alternatives, recommendations, ATT&CK mapping. |
| **Instance ID** | Deterministic ID `LAC-EV-XXX:<12 hex>` derived from the finding ID and dedupe key. |
| **Trust state** | `trusted`, `degraded`, `suppressed`, `unavailable`; categorical, with reasons. |
| **Suppression** | Direct evidence a source/capability was cleared, stopped, disabled, or interrupted during the window. |
| **Degradation** | Source present but incomplete, discontinuous, malformed, or inconsistent. |
| **Coverage** | Capability-level state: `observed`, `partial`, `blind`, `not_collected`. |
| **Capability** | What a source can support: process execution, PowerShell execution, logon activity, service installation, log integrity, file creation. |
| **Window** | Intended investigation interval in UTC. Explicit from the manifest, or inferred (with limits). |
| **Severity** | Investigation impact if the finding is true: critical, high, medium, low, info. |
| **Confidence** | Strength of the evidence: high, medium, low. |
| **Catalog** | `catalog/expectations.yaml`; versioned expectation definitions. |
| **Method** | Report section with tool/catalog versions, options, limits, and limitations. |
| **Golden report** | Byte-stable expected JSON/MD/HTML used to detect regressions. |
| **Gate** | Supervisor-run acceptance check for a wave (G0–G5). |
| **Slice** | One agent's implementation scope (A0–A7) with owned paths. |

## Windows and DFIR terms

| Term | Meaning |
|---|---|
| **EVTX** | Windows event log file format. v0.1 consumes XML exports, not the binary file. |
| **EVTX XML** | `wevtutil`/`Get-WinEvent` XML representation of events; root `<Events>`. |
| **Channel** | Named event log (Security, System, `Microsoft-Windows-Sysmon/Operational`, etc.). |
| **1102** | Security event: the audit log was cleared. |
| **104** | System event: a non-Security log was cleared; payload may name the log. |
| **1100** | Security event: Event Log service shut down (also on normal shutdown). |
| **4719** | Security event: system audit policy changed. |
| **4688** | Security event: process creation, if the subcategory is audited. |
| **4104** | PowerShell script block logging event; channel depends on Windows PowerShell vs PowerShell Core. |
| **Sysmon 1** | Sysmon process creation. |
| **Sysmon 4 / 16** | Sysmon service state change / configuration change. |
| **7036 / 7040** | Service state change / start type change (System). |
| **7045** | Service installed (System). |
| **auditpol /r** | Audit policy report format (CSV) used as a configuration snapshot. |
| **Prefetch** | Windows execution cache (`C:\Windows\Prefetch\*.pf`). v0.1 uses file metadata only. |
| **WEF** | Windows Event Forwarding; a way to collect logs off-host. |
| **EDR** | Endpoint detection and response; an independent telemetry source. |
| **ATT&CK** | MITRE adversary tactics/techniques knowledge base; used for finding tags, not attribution. |
| **T1070.001** | Clear Windows Event Logs. |
| **T1562.002** | Disable Windows Event Logging. |
| **T1562.001** | Disable or Modify Tools. |
| **T1059.001** | PowerShell. |
| **T1070.006** | Timestomp (candidate explanation for clock findings). |

## Agent and process terms

| Term | Meaning |
|---|---|
| **A0–A7** | Implementation slices: bootstrap, ingest, analysis, surface, collector, hardening, release, review. |
| **G0–G5** | Supervisor gates after the corresponding waves. |
| **`STATE.md`** | Human-owned status board; agents never edit it. |
| **`reports/A<n>.md`** | Agent evidence report; commands + outputs + self-assessment. |
| **Frozen contract** | Dataclass/protocol/schema/finding ID/CLI flag that agents may not change without approval. |
| **Ownership** | The path set an agent may edit. |
| **Indeterminate** | Expectation status: data insufficient; no finding emitted. |
| **Not applicable** | Expectation status: its preconditions are false. |
