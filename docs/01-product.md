# 01 — Product Definition

**Name:** Lacuna
**Tagline:** Evidence trust analysis for Windows DFIR.
**Version:** 0.1.0 (planned)
**License:** Apache-2.0
**CLI:** `lacuna`
**Bundle extension:** `.lacuna` directory (v0.1); zipped bundles are post-v0.1.

---

## 1. One sentence

Lacuna verifies a Windows DFIR evidence bundle, maps which telemetry sources
were collected, intact, and covering the investigation window, and explains what
the evidence can and cannot support.

## 2. Elevator pitch

An analyst receives a triage package: Security and System event logs, Sysmon, a
host snapshot, audit policy, and Prefetch metadata. The timeline shows nothing
between 02:00 and 08:00. Is that because nothing happened, because the log was
cleared, because audit policy was changed, because Sysmon was stopped, or because
the collector failed?

Lacuna answers with evidence: a trust state per source, a coverage map, findings
that cite the exact 1102/4719/7040/Sysmon event or configuration fact, explicit
benign alternatives, and a list of conclusions the evidence cannot support. It
runs offline, is deterministic, and produces a portable report a second analyst
can reproduce.

## 3. The problem

DFIR tools optimize for extraction and correlation. They assume the evidence is
there. In real intrusions:

- event logs are cleared (`1102`, `104`),
- audit policy is weakened (`4719`),
- the Event Log service is stopped or restarted (`1100`, `7036`, `7040`),
- Sysmon is stopped or reconfigured (Sysmon `4`, `16`; `7036`),
- PowerShell script-block logging is disabled,
- sources are missing from the collection, or
- a source is present but retained for only part of the window.

Analysts then interpret absence as inactivity. The result is a confident
timeline built on a blind source.

The gap is not another parser. The gap is **evidence trust**: a reproducible,
source-level assessment of integrity, coverage, expectations, and corroboration,
with findings that state their own limits.

## 4. Users and jobs

### Persona A — IR consultant / DFIR analyst

Receives a host triage package from a client. Needs to know quickly whether the
evidence is sufficient before promising conclusions.

Job: "Tell me which sources are blind, when, and what evidence proves it, so I
can scope collection and avoid overclaiming."

### Persona B — SOC / incident triage lead

Has EDR and SIEM data but needs to validate a host's local telemetry before
escalation.

Job: "Is this host's process and PowerShell telemetry trustworthy for the
incident window?"

### Persona C — Forensic lab / QA reviewer

Reviews another analyst's report. Needs a repeatable check that the evidence
supports the stated conclusions.

Job: "Show me the source inventory, the gaps, and the exact events behind each
trust judgment."

### Persona D — Detection engineer / forensic-readiness owner

Tests whether a host configuration would produce the telemetry needed for a
technique.

Job: "Which ATT&CK-relevant capabilities are blind on this build, and why?"

### Persona E — Educator / student

Needs a safe, synthetic lab that demonstrates anti-forensics and evidence
assessment without real victim data.

Job: "Give me a bundle with a cleared log and show me how the tool reasons."

---

## 5. Product principles

1. **Evidence over narrative.** Every finding cites events, artifacts, facts, or
   an integrity failure. No finding from intuition.
2. **Absence is a finding.** A missing source or a silent interval is evidence
   about collection or suppression, not proof of inactivity.
3. **Categorical, not pseudo-precise.** Trust states and confidence levels have
   definitions. No "87% trustworthy" score.
4. **Explain the alternative.** Each finding lists benign explanations and what
   evidence would discriminate them.
5. **Offline, deterministic, reproducible.** No network, no telemetry, no LLM.
   Same bundle + same `--now` = same bytes.
6. **Read-only.** The collector exports; the analyzer never executes bundle
   content.
7. **Say "indeterminate".** If the data cannot support a finding, say so.
8. **No compromise verdict.** The tool assesses evidence, not intent or guilt.
9. **Boring technology.** Python, argparse, dataclasses, pytest; minimal
   dependencies; no database for v0.1.
10. **Portable artifacts.** A bundle and a report can be handed to another
    analyst without this tool's infrastructure.

---

## 6. What Lacuna is and is not

### It is

- a bundle verifier and evidence inventory,
- a source-trust and coverage analyzer,
- an expectation engine over host configuration and observed activity,
- a finding/report generator with evidence references,
- a read-only Windows collector for native exports,
- a reproducible research and training artifact.

### It is not

- a full artifact parser (no binary EVTX, registry hive, `$MFT`, USN, or
  Prefetch content parsing in v0.1),
- a timeline explorer or graph database,
- a SIEM or real-time monitor,
- an EDR or live-response tool,
- a malware detector or sandbox,
- a claim-verification framework (CAFE-style),
- a legal admissibility certification,
- an LLM assistant,
- proof that a host was or was not compromised.

---

## 7. v0.1 scope

### In scope

**Source kinds (7):**

1. `evtx_xml` — event XML with an `<Events>` root (collector output).
2. `auditpol_csv` — raw `auditpol /get /category:* /r` report.
3. `channels_json` — channel state from `Get-WinEvent -ListLog` (normalized).
4. `host_json` — host snapshot: OS, services, Defender, PowerShell logging,
   artifact presence.
5. `file_listing_json` — file metadata for Prefetch (and future artifact
   directories).
6. `reg_text` — targeted `.reg` exports for logging/channel configuration.
7. `jsonl_events` — normalized events for synthetic fixtures and interop.

**Findings (14):** `LAC-EV-001` … `LAC-EV-014` (see `docs/05-findings.md`).

**Expectations (10):** process auditing, 4688 presence, PowerShell 4104
presence, Sysmon process presence, Security/System window coverage, PowerShell
and Sysmon channel readiness, retention, and audit-policy readiness.

**Reports (3):** JSON (schema-versioned), Markdown, self-contained HTML (no
JavaScript, no external assets).

**CLI:** `verify`, `sources`, `analyze`, `explain`, `catalog`, `collect`,
`version`.

**Collector:** PowerShell 5.1, read-only, native exports, SHA-256 manifest.

**Quality:** deterministic tests, synthetic bundles, security tests,
100k-event performance target, no high-severity false positives on clean
fixtures.

### Out of scope (v0.1)

- Binary EVTX/registry parsing; zipped or encrypted bundles.
- Prefetch content, `$MFT`, USN journal, SRUM, Amcache parsing.
- GUI, dashboard, database, server, multi-user mode.
- Sigma export, ATT&CK Navigator export, LLM assistance.
- Claim-level verification, timeline visualization, diff mode.
- Live response, containment, remediation, fleet collection.
- Cloud, macOS, Linux source collectors.
- Legal admissibility or expert-witness claims.

---

## 8. Core concepts

| Concept | Definition |
|---|---|
| **Bundle** | Directory of evidence sources plus `manifest.json` with SHA-256 hashes, provenance, host, and window. The unit of verification and reproducibility. |
| **Source** | One manifest entry and its file: a channel export, audit policy, channel state, host snapshot, file listing, registry export, or JSONL event set. |
| **Event** | Normalized record with source, UTC timestamp, channel, provider, event code, record ID, user, fields, raw reference. |
| **Artifact** | Metadata record from a file listing (v0.1: Prefetch file). Not parsed content. |
| **Fact** | A named, typed observation from a source or derivation (`config.audit.process_creation`, `activity.executions`, `source.evtx-security.events`). |
| **Trust state** | `trusted`, `degraded`, `suppressed`, or `unavailable`, with reasons and evidence. |
| **Expectation** | A declarative rule: if these facts hold, evidence of this kind should exist. Status: `satisfied`, `unsatisfied`, `indeterminate`, `not_applicable`. |
| **Finding** | An explainable conclusion with ID, severity, confidence, evidence refs, alternatives, recommendations, ATT&CK mapping. |
| **Coverage** | Whether a capability (process execution, PowerShell, logon, service install, log integrity, file creation) is observed, partial, or blind. |
| **Window** | Intended investigation interval, UTC. Required for trust coverage; inferred only with an explicit warning. |

---

## 9. User journeys

### Journey 1 — Triage a suspicious host package

1. Analyst runs `lacuna verify case-01/`; hashes and paths pass.
2. `lacuna analyze case-01/ -o out/` produces a summary: Security `suppressed`,
   Sysmon `trusted`, PowerShell `degraded`.
3. The top finding cites Security `1102` at 02:11 UTC and a 6-hour gap.
4. The report lists "conclusions not supported": no process timeline before
   02:11, no attribution of the clear without corroboration.
5. Analyst collects the missing period from EDR and WEF, adds it as a new
   bundle, and re-runs.

### Journey 2 — Forensic readiness check

1. Admin runs `lacuna collect --out host-01 --start 7d --end now`.
2. Analyst runs `lacuna analyze host-01`.
3. Findings show process auditing enabled but no 4688 in the last 24h, and
   PowerShell logging disabled on the Core channel.
4. The report is used as evidence to change group policy, not to accuse anyone.

### Journey 3 — Reproduce a colleague's conclusion

1. Reviewer receives `report.json` and the bundle.
2. `lacuna verify` and `lacuna analyze --now <original>` reproduce the same
   findings and instance IDs.
3. `lacuna explain report.json LAC-EV-007:ab12cd34ef56` prints the expectation,
   facts, evidence, alternatives, and limits.

---

## 10. UX principles

- **CLI first, report as artifact.** The terminal gives a summary; the report is
  the deliverable.
- **No color-only meaning.** State names and labels accompany color.
- **Progressive detail.** Summary → findings → evidence → raw reference.
- **Stable IDs.** Finding instance IDs are deterministic and quotable.
- **Actionable next step.** Every finding says what to collect or check next.
- **Honest emptiness.** A clean bundle says "no trust findings" and still lists
  what was evaluated; it does not claim the host is clean.
- **Offline HTML.** One file, readable in any browser, printable, no scripts.

---

## 11. Success metrics (v0.1)

### Functional

- All 7 source kinds parse valid fixtures and degrade safely on malformed ones.
- All 14 finding types are produced by at least one scenario.
- Clean fixtures produce zero `high`/`critical` findings.
- The collector produces a bundle that `verify` accepts.
- JSON report validates against the published schema.

### Quality

- `pytest`, `ruff`, `mypy` pass on Windows and Linux.
- No XXE, path traversal, HTML injection, or ANSI injection in the security
  suite.
- 100k events analyze in < 10 s and < 1 GiB RSS on the development machine.
- Two runs with the same `--now` are byte-identical.
- Every finding has ≥ 1 evidence reference (tested).
- No finding language asserts compromise or intent.

### Usability

- A new analyst can go from bundle to top-three findings using only
  `README.md` and `lacuna --help`.
- The HTML report is understandable without the CLI.
- `explain` answers "why did this fire?" for every finding.

### Research/training

- A synthetic corpus covers clear, audit weakening, service stop, gap,
  retention, clock skew, missing 4688, missing 4104, Sysmon stop, disagreement,
  collection gap, channel readiness, parse failure, integrity failure.
- The corpus contains no real host data.

---

## 12. Positioning

| Tool | Primary question | Lacuna relationship |
|---|---|---|
| Plaso / Timesketch | What events happened, in what order? | Complementary; Lacuna assesses source trust first |
| Velociraptor / KAPE | How do I collect and query endpoints? | Complementary; Lacuna can consume their exports |
| Hayabusa / Chainsaw / Sigma | Does this event match a detection? | Complementary; Lacuna explains why the event may be missing |
| SIEM log-health | Is ingestion working now? | Different timeframe; Lacuna assesses historical evidence |
| CAFE (research) | Does this claim survive cross-artifact verification? | Adjacent; Lacuna is source-centric and operational |
| AgentDFIR | What did AI agents do on this host? | Adjacent; different artifact domain |
| Commercial log-tampering | Did someone tamper with logs? | Lacuna is offline, bundle-level, explainable, open source |

## 13. Long-term direction

- **v0.2:** zipped bundles, diff mode (compare two windows/hosts), redaction
  profiles, custom expectation catalogs, EVTX binary ingestion.
- **v0.3:** Prefetch/USN/Amcache content parsers, timeline view, more Windows
  artifacts, claim-verification adapter.
- **v0.4:** multi-host fleet readiness, Linux/macOS collectors, integration with
  IR platforms via JSON.
- **Long term:** a standard, portable "evidence trust manifest" that other DFIR
  tools can emit and consume. The trust layer should outlive this one tool.

## 14. Constraints and non-negotiables

- Offline analysis; no network calls at runtime.
- Read-only collection; no host modification.
- No real evidence in the repository.
- No offensive capability; no exploitation; no credential access.
- No attribution or guilt verdicts.
- Windows 10/11 as the v0.1 evidence domain; analyzer cross-platform.
- Apache-2.0 license; dependencies pinned via `uv.lock`.

## 15. What done looks like

A skeptic can:

1. clone the repo, `uv sync`, and run the CLI;
2. verify a synthetic bundle and see a hash mismatch fail closed;
3. analyze a bundle with a cleared Security log and see a critical finding that
   cites the 1102 event and states what is now unknown;
4. analyze a clean bundle and see no high-severity findings;
5. open the HTML report offline and find no active content;
6. run the security suite and see XXE/path traversal/injection rejected;
7. reproduce the exact report with the same `--now`;
8. read the docs and understand why every rule exists and where it is weak.

That is the bar for v0.1.
