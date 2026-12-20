# Lacuna Handbook

The handbook is the single product and contributor reference. The
[roadmap](./roadmap.md) is the single milestone plan, task board, and cumulative
backlog. Tests and synthetic fixtures live under [`project/tests/`](../tests/).

## What Lacuna does

Lacuna is an offline, evidence-first DFIR tool for Windows-host bundles. It
verifies bundle integrity, inventories and assesses each source, evaluates
expectations about available telemetry, and emits findings that explain what
the evidence can and cannot support. It complements collection and timeline
tools; it is not a timeline viewer, EDR, live-response tool, compromise
verdict, or claim-verification system.

Every finding must cite evidence. Missing or malformed data is not a clean
result. Source trust (`trusted`, `degraded`, `suppressed`, `unavailable`) is
separate from capability coverage (`observed`, `partial`, `blind`,
`not_collected`). Uncertainty stays explicit.

## Quick start

Python 3.11+ and `uv` are required for repository development:

```powershell
uv sync --dev
uv run lacuna --help
uv run lacuna verify project/tests/fixtures/bundles/clean_minimal
uv run lacuna analyze project/tests/fixtures/bundles/clear_security `
  -o out --format json,md,html --now 2026-11-30T12:00:00Z
```

The analyzer works offline on Windows and Linux. Collection uses Windows
PowerShell 5.1 and is read-only. Collect only from systems you own or are
authorized to examine; some sources require elevation. The output directory
must be outside the bundle.

Run `lacuna explain REPORT.json INSTANCE_ID` to inspect one finding and
`lacuna catalog --json` to list the implemented expectations and findings.
Use a fixed UTC `--now` when byte-for-byte reproducibility is required.

## Read a report

- **Summary:** source states, finding counts, and the strongest judgments.
- **Findings:** cited evidence, limits, alternatives, and next collection
  steps.
- **Source inventory:** parsed counts, time span, trust state, and reasons.
- **Expectations:** satisfied, unsatisfied, indeterminate, or not applicable.
- **Coverage:** observed, partial, blind, or not collected.
- **Method:** window, catalog, options, limits, and limitations.

`trusted` does not mean complete or truthful. A matching hash proves
consistency with the manifest, not authenticity. A report is decision support,
not a legal-admissibility certification.

## Supported inputs and boundaries

The current implementation supports EVTX XML, `auditpol /r` CSV,
channel-state JSON, host-snapshot JSON, file-listing JSON (Prefetch metadata),
targeted registry text, and normalized JSONL events. Bundles are directories
with a `manifest.json`; zip bundles, binary EVTX, and registry hives are not
supported.

The Windows collector's default event channels include Task Scheduler
Operational. Collection remains time-windowed and bounded per channel; task
records can contain task names, executable paths, and account identifiers.

Reports are JSON, Markdown, and self-contained HTML. HTML contains no
JavaScript or remote assets and uses a restrictive CSP. Reports may contain
hostnames, usernames, SIDs, paths, and short evidence excerpts; handle them as
sensitive case data. There is no automatic redaction. Do not commit real
evidence, private-data hashes, credentials, or reports containing personal
data.

The collector writes only to its requested output directory and does not
change services, logs, registry settings, or host configuration. The analyzer
does not make network calls or execute bundle content. Use an isolated
environment for hostile bundles.

## Project map

| Path | Purpose |
|---|---|
| `src/lacuna/cli.py` | Stable argparse interface and dispatch |
| `src/lacuna/cli_commands/` | Per-command workflows |
| `src/lacuna/model/` | Bundle and domain data structures |
| `src/lacuna/ingest/` | Bounded source parsers |
| `src/lacuna/analyze/` | Facts, expectations, findings, source trust, coverage |
| `src/lacuna/report/` | JSON, Markdown, HTML writers and template |
| `src/lacuna/security/`, `src/lacuna/util/` | Shared safety and deterministic primitives |
| `src/lacuna/catalog/` | Built-in declarative expectation catalog |
| `collector/` | Read-only Windows PowerShell collector |
| `packaging/windows/`, `scripts/release/` | Windows packaging and release tooling |
| `project/tests/` | Unit, integration, security, performance, collector, and packaging tests |
| `project/docs/` | This handbook and the canonical roadmap |
| `reports/` | Report template and milestone evidence |

Runtime dependencies are `defusedxml`, PyYAML, and Jinja2. Python `>=3.11` is
supported by the package metadata. Platform support claims are limited to
tested configurations in the [roadmap](./roadmap.md#current-status); Windows
10 and non-English Windows UI validation remain unverified.

## Project navigation

- [Roadmap, status, milestones, backlog, and execution rules](./roadmap.md)
- [Report template](../../reports/TEMPLATE.md)
- [Security reporting policy](../../SECURITY.md)
- [Project history](#project-history)
- [Test suite](../tests/)

## Reference index

| Topic | Topic |
|---|---|
| [Research](#research) | [Product definition](#product) |
| [Domain model](#domain-model) | [Architecture](#architecture) |
| [Bundle format](#bundle-format) | [Findings and report schema](#findings) |
| [CLI and report UX](#cli-and-report-ux) | [Testing](#testing) |
| [Security](#security) | [Decision records](#decisions) |
| [Risks and limitations](#risks) | [Glossary](#glossary) |
| [Repository overview](#repository-overview) | [User guide](#user-guide) |
| [Portable Windows distribution](#windows-portable) | [Design notes](#design-notes) |

## Reference library

The detailed v0.1 contracts and supporting material are retained below as
collapsible sections. They explain the implemented data model and safety
constraints; historical scope descriptions do not supersede the current
roadmap or establish support beyond recorded tests.

<a id="research"></a>
<details>
<summary>Research and concept selection</summary>

### 00 — Research, Landscape, and Concept Selection

**Date:** 2026-11-30
**Author:** product discovery pass
**Status:** decision record; supersedes no prior work

---

#### 1. Method

The goal was to choose a cybersecurity product that is useful, technically
deep, original enough to justify itself, implementable on a Windows workstation,
and testable without real victim data or offensive operations.

The evaluation used six criteria, scored 1–5:

| Criterion | Question |
|---|---|
| Usefulness | Does it solve a problem a real defender has this quarter? |
| Originality | Is it meaningfully different from existing tools and research? |
| Depth | Does it require real domain, protocol, and engineering work? |
| Feasibility | Can a small team of coding agents build v0.1 offline on Windows? |
| Testability | Can behavior be proven with synthetic, deterministic tests? |
| Durability | Will it still matter in 3–5 years? |

Sources were read in November 2026. The landscape moves; citations are dated in
the source list.

---

#### 2. What the landscape looks like

##### 2.1 Extraction and timelines are commoditized

Plaso/log2timeline, Timesketch, Velociraptor, KAPE, EvtxECmd, Hayabusa, and
Chainsaw cover artifact extraction, timeline creation, endpoint collection,
event-log detection, and hunting. They are mature and widely deployed. Building
another parser or timeline explorer would be a clone with a worse maintenance
story.

The important limitation is architectural: these tools answer **"what events can
we extract and correlate?"** They generally do not answer **"which sources were
blind, and should this evidence exist at all?"** Analysts are expected to know
that a missing 4688 is not the same as no process execution. Under incident
pressure, that assumption is exactly what fails.

##### 2.2 Evidence trust is becoming a research topic

- **CAFE (DFRWS APAC 2026)** links examiner-supplied claims to normalized
  evidence and represents provenance, support, conflict, and explained absence
  across artifact families. It reports "no high severity conflicts in clean
  runs" and localized 34 of 36 manipulated runs in a controlled evaluation. It
  is the closest research to this product. It is claim-centric and a research
  framework, not an operational collector/analyzer.
- **Timestamp-manipulation studies (DFRWS 2020; ESWA 2025)** show that NTFS
  timestamps and cross-artifact patterns can expose timestomping, but also that
  reliability varies by artifact and workload.
- **The 2025 SoK on timeline-based event reconstruction** explicitly calls for
  verification methods that establish whether evidence is trustworthy, not just
  how to order it.

This validates the problem and narrows the gap: the missing piece is
**source-centric, operational evidence-trust assessment**.

##### 2.3 Log-tampering detection exists, but at event granularity

Splunk Security Content ships an "Windows Audit Policy Tampering" analytic story
and detections for audit policy changes and log clearing. Elastic ships a
"Windows Event Logs Cleared" rule. Lumu documents commercial log-tampering
detection. CISA's eviction guidance recommends monitoring audit-policy changes.

These are per-detection rules inside a SIEM. They do not:

- verify the integrity of an offline evidence bundle,
- inventory every source's coverage and parse health,
- evaluate whether expected evidence should exist given host configuration, or
- produce a portable, explainable trust assessment for an investigation.

##### 2.4 Agent-artifact forensics is adjacent

**AgentDFIR (2026)** collects and analyzes Claude Code, Codex, Cursor, and
similar agent transcripts, with evidence states, collection-health verdicts, and
MITRE coverage. It is an important adjacent product: it proves that
evidence-first framing and "what the source cannot tell you" language resonate.
It is scoped to AI-agent artifacts, not to Windows event-log and host telemetry
trust. Lacuna should cite it as prior art, not compete with it.

##### 2.5 SIEM "log source health" is operational, not forensic

SIEMs monitor ingestion lag and agent heartbeats. That is a different question:
"is the pipeline receiving data now?" Lacuna asks, "was this evidence source
capable of supporting this historical conclusion, and what proves otherwise?"

---

#### 3. Candidate concepts

| # | Concept | Usefulness | Originality | Depth | Feasibility | Testability | Durability | Total |
|---|---|---|---|---|---|---|---|---|
| 1 | **Windows evidence-trust analyzer** (chosen) | 5 | 4 | 4 | 5 | 5 | 5 | **28** |
| 2 | Agent runtime capability profiler + IFC firewall | 5 | 3 | 4 | 5 | 5 | 4 | 26 |
| 3 | Browser-extension capability auditor | 4 | 3 | 3 | 4 | 4 | 4 | 22 |
| 4 | CI/CD workflow supply-chain scanner | 4 | 2 | 3 | 4 | 5 | 3 | 21 |
| 5 | Detection-as-code coverage compiler | 4 | 2 | 3 | 3 | 4 | 3 | 19 |
| 6 | Cloud IAM attack-path analyzer | 3 | 2 | 3 | 3 | 3 | 3 | 17 |

##### 3.1 Why not the agent runtime firewall?

Strong problem, and a strong runner-up. The space is crowded and moving fast:
Microsoft publishes an MCP security-gateway specification and an Agent
Governance Toolkit; AWS documents AgentCore policy; academic work includes
MiniScope, MCP-Secure, and PEP-style runtime enforcement; vendors sell MCP
gateways and taint analysis. A credible product would need to pick a narrow
differentiator (for example, learn-then-lock capability synthesis), integrate
with rapidly changing agent frameworks, and compete on distribution. It is
buildable, but v0.1 would be judged against a flood of similar demos.

##### 3.2 Why not the browser-extension auditor?

Real enterprise need: extensions are rarely inventoried, permissions are broad,
and ownership can change silently. But enterprise vendors already sell extension
visibility and control, the open-source scanners are weak mainly because static
analysis of obfuscated JavaScript is hard, and the result is often a permission
score rather than a defensible finding. Feasible, but less distinctive and less
aligned with the available Windows/DFIR context.

##### 3.3 Why not the CI/CD scanner?

Excellent existing tools: `zizmor`, `poutine`, `actionlint`, and Scorecard cover
the high-value checks. A new entrant would need a new analysis angle, and the
scope is broad (many CI systems). Low originality, high maintenance.

##### 3.4 Why not the detection-coverage compiler?

Sigma, ATT&CK, DeTT&CT, Atomic Red Team, and vendor content already dominate the
mapping space. Coverage numbers are notoriously easy to generate and hard to
validate. The product would be a mapping exercise unless it modeled telemetry
configuration, which is close to Lacuna's expectation engine but with more
competition and less direct evidence.

---

#### 4. Selected concept

##### 4.1 Thesis

> Existing DFIR tooling asks what the evidence says. Lacuna asks whether the
> evidence was capable of saying anything, and makes the answer auditable.

A Windows host investigation produces a bundle of exports. Before analysts build
a timeline or test a claim, Lacuna:

1. verifies the bundle's integrity and provenance,
2. inventories every source's coverage, continuity, and parse health,
3. evaluates declarative expectations about what evidence should exist given
   observed activity and host configuration,
4. detects suppression and corroboration failures,
5. emits findings that state what the evidence supports, what it cannot
   support, benign alternatives, and the next collection step.

##### 4.2 Differentiation

| Existing approach | What it does | What Lacuna adds |
|---|---|---|
| Plaso / Timesketch / Hayabusa | Extract, timeline, detect | Source-level trust and coverage assessment before conclusions |
| Velociraptor / KAPE | Collect and query endpoints | Portable, offline bundle assessment with expectations and evidence |
| SIEM rules | Detect a clear event or audit change | Bundle-level context, cross-source expectations, explainable blind spots |
| CAFE | Verify examiner-supplied claims | Source-centric assessment that does not require a claim; operational CLI/collector |
| AgentDFIR | Forensic analysis of agent artifacts | General Windows telemetry trust, not agent transcripts |
| Log-source health monitoring | Is ingestion working now? | Was this historical evidence capable of supporting this conclusion? |

##### 4.3 Why this is not a clone

- The primary object is a **source trust state**, not an event or a claim.
- The primary output is **what cannot be concluded**, with evidence.
- The engine is driven by an **expectation catalog** over host configuration and
  observed activity, not by signatures.
- The deliverable is a **portable bundle + deterministic report** that another
  analyst can reproduce offline.
- It is deliberately complementary to claim verification and timeline tools;
  v0.2 can consume their outputs.

##### 4.4 What would falsify the thesis

- Analysts do not need a separate trust layer; per-event detections are enough.
- False positives from absence-based rules make the trust states unusable.
- Collecting native exports is too operationally painful compared with existing
  triage tools.
- Claim-centric tools absorb source trust as a feature before v0.1 ships.

Mitigations: conservative rules, clean-baseline tests, explicit alternatives,
no numeric trust score, collector that uses only built-in Windows tools, and a
bundle format that other collectors can target. The product should earn trust by
saying "indeterminate" when the data cannot support a finding.

---

#### 5. Product implications

- **Windows first**, but the analyzer is cross-platform. The collector is
  PowerShell 5.1, read-only, and uses native exports rather than binary parsers.
- **Offline and deterministic.** No network, no LLM, no cloud. This is both a
  security property and a forensic property.
- **Text formats in v0.1.** EVTX XML, `auditpol /r` CSV, JSON, `.reg`, JSONL.
  Binary EVTX/registry parsing is a later optimization, not a prerequisite.
- **Categorical trust, not a score.** `trusted`, `degraded`, `suppressed`,
  `unavailable`, each with reasons.
- **Every finding cites evidence.** If the evidence is absent, the finding is
  about the absence, not about an attacker.
- **No host compromise verdict.** The tool assesses evidence, not guilt.

---

#### 6. Source list

##### DFIR and evidence trust

1. CAFE — claim-level cross-artifact verification, DFRWS APAC 2026.
   https://dfrws.org/presentation/cafe-a-claim-level-cross-artifact-verification-framework-for-assessing-the-reliability-of-windows-forensic-evidence-under-anti-forensic-manipulation
2. Artifacts for Detecting Timestamp Manipulation in NTFS on Windows and Their
   Reliability, DFRWS 2020.
   https://dfrws.org/wp-content/uploads/2020/05/Artifacts-for-Detecting-Timestamp-Manipulati_2020_Forensic-Science-Internati.pdf
3. A practical approach to detecting file timestamp manipulation for digital
   forensic investigations, ESWA 2025.
   https://dl.acm.org/doi/10.1016/j.eswa.2025.128630
4. SoK: Timeline based event reconstruction for digital forensics, 2025.
   https://www.sciencedirect.com/science/article/pii/S266628172500071X
5. NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident
   Response.
   https://csrc.nist.gov/pubs/sp/800/86/final
6. Plaso.
   https://plaso.readthedocs.io/
7. Timesketch.
   https://timesketch.org/
8. Velociraptor timelines.
   https://docs.velociraptor.app/blog/2024/2024-09-12-timelines
9. KAPE.
   https://www.kroll.com/en/insights/publications/cyber/kroll-artifact-parser-extractor-kape
10. Hayabusa.
    https://github.com/Yamato-Security/hayabusa
11. Chainsaw.
    https://github.com/WithSecureLabs/chainsaw

##### Evidence suppression and detection

12. Microsoft event 1102 (Security log cleared).
    https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102
13. Microsoft event 104 (non-Security log cleared).
    https://www.arden-security.com/windows-event-id/104
14. Microsoft event 4719 (audit policy changed).
    https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4719
15. Microsoft event 4688 (process creation).
    https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
16. Microsoft `auditpol get`.
    https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-get
17. Sysmon documentation.
    https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
18. PowerShell logging on Windows.
    https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows
19. Splunk Security Content — Windows Audit Policy Tampering.
    https://research.splunk.com/stories/windows_audit_policy_tampering/
20. Elastic — Windows Event Logs Cleared.
    https://www.elastic.co/guide/en/security/8.19/windows-event-logs-cleared.html
21. Lumu — Log Tampering Detection.
    https://docs.lumu.io/portal/en/kb/articles/log-tampering-detection
22. CISA Eviction Strategies — audit policy tampering, CM0140.
    https://www.cisa.gov/eviction-strategies-tool/info-countermeasures/CM0140
23. MITRE ATT&CK T1070.001, Clear Windows Event Logs.
    https://attack.mitre.org/techniques/T1070/001/
24. MITRE ATT&CK T1562.002, Disable Windows Event Logging.
    https://attack.mitre.org/techniques/T1562/002/

##### Adjacent and rejected candidates

25. AgentDFIR.
    https://github.com/efij/AgentDFIR
26. Microsoft — MCP Security Gateway specification.
    https://microsoft.github.io/agent-governance-toolkit/specs/MCP-SECURITY-GATEWAY-1.0/
27. MiniScope — least privilege for tool-calling agents.
    https://arxiv.org/html/2512.11147v1
28. MCP-Secure — runtime access control for LLM agent tooling.
    https://ieeexplore.ieee.org/ielx8/8782664/11319293/11394790.pdf
29. LayerX Enterprise Browser Extension Security Report 2025.
    https://go.layerxsecurity.com/hubfs/LayerX_Enterprise_Browser_Extension_Security_Report_2025.pdf
30. OWASP Browser Extension Vulnerabilities Cheat Sheet.
    https://cheatsheetseries.owasp.org/cheatsheets/Browser_Extension_Vulnerabilities_Cheat_Sheet.html
31. zizmor.
    https://github.com/woodruffw/zizmor
32. poutine.
    https://github.com/boostsecurityio/poutine
33. Sigma.
    https://github.com/SigmaHQ/sigma
34. DeTT&CT.
    https://github.com/rabobank-cdc/DeTTECT

---

#### 7. Decision

Proceed with **Lacuna**: an offline, source-centric evidence-trust analyzer for
Windows DFIR bundles. v0.1 is deliberately narrow: seven text source kinds,
fourteen finding types, ten expectations, three report formats, one read-only
collector, deterministic tests. The rest is backlog.

The design that follows is in `handbook.md#product` through
`handbook.md#glossary`. Implementation contracts are frozen in
`handbook.md#architecture`, `handbook.md#bundle-format`, `handbook.md#findings`,
and `handbook.md#cli-and-report-ux`.

</details>

<a id="product"></a>
<details>
<summary>Product definition</summary>

### 01 — Product Definition

**Name:** Lacuna
**Tagline:** Evidence trust analysis for Windows DFIR.
**Version:** 0.1.0 (planned)
**License:** Apache-2.0
**CLI:** `lacuna`
**Bundle extension:** `.lacuna` directory (v0.1); zipped bundles are post-v0.1.

---

#### 1. One sentence

Lacuna verifies a Windows DFIR evidence bundle, maps which telemetry sources
were collected, intact, and covering the investigation window, and explains what
the evidence can and cannot support.

#### 2. Elevator pitch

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

#### 3. The problem

DFIR tools optimize for extraction and correlation. They assume the evidence is
there. In real intrusions:

- event logs are cleared (`1102`, `104`),
- audit policy is weakened (`4719`),
- the Event Log service stops or changes state/start type (`1100`, `7036`,
  `7040`),
- Sysmon is stopped or reconfigured (Sysmon `4`, `16`; `7036`),
- PowerShell script-block logging is disabled,
- sources are missing from the collection, or
- a source is present but retained for only part of the window.

Analysts then interpret absence as inactivity. The result is a confident
timeline built on a blind source.

The gap is not another parser. The gap is **evidence trust**: a reproducible,
source-level assessment of integrity, coverage, expectations, and corroboration,
with findings that state their own limits.

#### 4. Users and jobs

##### Persona A — IR consultant / DFIR analyst

Receives a host triage package from a client. Needs to know quickly whether the
evidence is sufficient before promising conclusions.

Job: "Tell me which sources are blind, when, and what evidence proves it, so I
can scope collection and avoid overclaiming."

##### Persona B — SOC / incident triage lead

Has EDR and SIEM data but needs to validate a host's local telemetry before
escalation.

Job: "Is this host's process and PowerShell telemetry trustworthy for the
incident window?"

##### Persona C — Forensic lab / QA reviewer

Reviews another analyst's report. Needs a repeatable check that the evidence
supports the stated conclusions.

Job: "Show me the source inventory, the gaps, and the exact events behind each
trust judgment."

##### Persona D — Detection engineer / forensic-readiness owner

Tests whether a host configuration would produce the telemetry needed for a
technique.

Job: "Which ATT&CK-relevant capabilities are blind on this build, and why?"

##### Persona E — Educator / student

Needs a safe, synthetic lab that demonstrates anti-forensics and evidence
assessment without real victim data.

Job: "Give me a bundle with a cleared log and show me how the tool reasons."

---

#### 5. Product principles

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

#### 6. What Lacuna is and is not

##### It is

- a bundle verifier and evidence inventory,
- a source-trust and coverage analyzer,
- an expectation engine over host configuration and observed activity,
- a finding/report generator with evidence references,
- a read-only Windows collector for native exports,
- a reproducible research and training artifact.

##### It is not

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

#### 7. v0.1 scope

##### In scope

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

**Findings (14):** `LAC-EV-001` … `LAC-EV-014` (see `handbook.md#findings`).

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

##### Out of scope (v0.1)

- Binary EVTX/registry parsing; zipped or encrypted bundles.
- Prefetch content, `$MFT`, USN journal, SRUM, Amcache parsing.
- GUI, dashboard, database, server, multi-user mode.
- Sigma export, ATT&CK Navigator export, LLM assistance.
- Claim-level verification, timeline visualization, diff mode.
- Live response, containment, remediation, fleet collection.
- Cloud, macOS, Linux source collectors.
- Legal admissibility or expert-witness claims.

---

#### 8. Core concepts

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

#### 9. User journeys

##### Journey 1 — Triage a suspicious host package

1. Analyst runs `lacuna verify case-01/`; hashes and paths pass.
2. `lacuna analyze case-01/ -o out/` produces a summary: Security `suppressed`,
   Sysmon `trusted`, PowerShell `degraded`.
3. The top finding cites Security `1102` at 02:11 UTC and a 6-hour gap.
4. The report lists "conclusions not supported": no process timeline before
   02:11, no attribution of the clear without corroboration.
5. Analyst collects the missing period from EDR and WEF, adds it as a new
   bundle, and re-runs.

##### Journey 2 — Forensic readiness check

1. Admin runs `lacuna collect --out host-01 --start 7d --end now`.
2. Analyst runs `lacuna analyze host-01`.
3. Findings show process auditing enabled but no 4688 in the last 24h, and
   PowerShell logging disabled on the Core channel.
4. The report is used as evidence to change group policy, not to accuse anyone.

##### Journey 3 — Reproduce a colleague's conclusion

1. Reviewer receives `report.json` and the bundle.
2. `lacuna verify` and `lacuna analyze --now <original>` reproduce the same
   findings and instance IDs.
3. `lacuna explain report.json LAC-EV-007:ab12cd34ef56` prints the expectation,
   facts, evidence, alternatives, and limits.

---

#### 10. UX principles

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

#### 11. Success metrics (v0.1)

##### Functional

- All 7 source kinds parse valid fixtures and degrade safely on malformed ones.
- All 14 finding types are produced by at least one scenario.
- Clean fixtures produce zero `high`/`critical` findings.
- The collector produces a bundle that `verify` accepts.
- JSON report validates against the published schema.

##### Quality

- `pytest`, `ruff`, `mypy` pass on Windows and Linux.
- No XXE, path traversal, HTML injection, or ANSI injection in the security
  suite.
- 100k events analyze in < 10 s and < 1 GiB RSS on the development machine.
- Two runs with the same `--now` are byte-identical.
- Every finding has ≥ 1 evidence reference (tested).
- No finding language asserts compromise or intent.

##### Usability

- A new analyst can go from bundle to top-three findings using only
  `README.md` and `lacuna --help`.
- The HTML report is understandable without the CLI.
- `explain` answers "why did this fire?" for every finding.

##### Research/training

- A synthetic corpus covers clear, audit weakening, service stop, gap,
  retention, clock skew, missing 4688, missing 4104, Sysmon stop, disagreement,
  collection gap, channel readiness, parse failure, integrity failure.
- The corpus contains no real host data.

---

#### 12. Positioning

| Tool | Primary question | Lacuna relationship |
|---|---|---|
| Plaso / Timesketch | What events happened, in what order? | Complementary; Lacuna assesses source trust first |
| Velociraptor / KAPE | How do I collect and query endpoints? | Complementary; Lacuna can consume their exports |
| Hayabusa / Chainsaw / Sigma | Does this event match a detection? | Complementary; Lacuna explains why the event may be missing |
| SIEM log-health | Is ingestion working now? | Different timeframe; Lacuna assesses historical evidence |
| CAFE (research) | Does this claim survive cross-artifact verification? | Adjacent; Lacuna is source-centric and operational |
| AgentDFIR | What did AI agents do on this host? | Adjacent; different artifact domain |
| Commercial log-tampering | Did someone tamper with logs? | Lacuna is offline, bundle-level, explainable, open source |

#### 13. Roadmap

The v0.2–v0.4 future plan in this original product definition is historical.
The current sequence, scope, status, acceptance evidence, and deferred work
are maintained only in [the canonical roadmap](roadmap.md).

#### 14. Constraints and non-negotiables

- Offline analysis; no network calls at runtime.
- Read-only collection; no host modification.
- No real evidence in the repository.
- No offensive capability; no exploitation; no credential access.
- No attribution or guilt verdicts.
- Windows 10/11 as the v0.1 evidence domain; analyzer cross-platform.
- Apache-2.0 license; dependencies pinned via `uv.lock`.

#### 15. What done looks like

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

</details>

<a id="domain-model"></a>
<details>
<summary>Domain model and evidence-trust rules</summary>

### 02 — Domain Specification: Evidence Trust

**Status:** frozen for v0.1. Implementation must follow this document.
**Audience:** analysis agent (A2), reviewer (A7), and any human checking whether a
finding is justified.

This document defines what Lacuna means by trust, which Windows facts it uses,
how expectations are evaluated, and where the heuristics are weak. Read it with
`handbook.md#findings`, which defines the exact finding catalog and language.

---

#### 1. Epistemic stance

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

#### 2. Definitions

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

#### 3. Trust-state model

##### 3.1 States

| State | Meaning | Typical causes |
|---|---|---|
| `trusted` | Source was collected, parsed, covers its expected role, and has no integrity findings. | No findings affecting the source; events present or legitimately empty. |
| `degraded` | Source is usable but incomplete or inconsistent. | Unexplained gap, retention loss, clock anomaly, partial parse failure, cross-source disagreement, audit policy weakened, channel undersized. |
| `suppressed` | Evidence shows the source or its capability was cleared, stopped, or disabled during the window. | 1102/104, 1100/6006/7036, Sysmon 4 stop, channel disabled. |
| `unavailable` | Source was not collected, is unreadable, or parsed to zero events when content was expected. | Not in manifest, missing file, parse failure, channel not found. |

##### 3.2 Precedence

For a single source: `unavailable` > `suppressed` > `degraded` > `trusted`.

A source may carry several reasons; the state is the worst, and the report lists
all reasons. A source that is `suppressed` is still `degraded` in the sense that
its coverage is incomplete; do not conflate the two in text.

##### 3.3 Zero-event sources

A source with zero events is not automatically degraded. It is:

- `degraded` with reason `no_events_with_host_activity` if other continuity
  sources show activity inside the window, or
- `trusted` with a note `no_events_in_window` if no other source shows host
  activity, or
- `unavailable` if the file is missing/unparseable.

This distinction prevents an idle VM from generating a wall of findings.

##### 3.4 Source versus capability

Trust is per source; coverage is per capability. Example: Security may be
`degraded` because process auditing was disabled, while logon coverage from the
same source remains `observed`. The report must show both.

##### 3.5 Trust effects by finding

| Finding | Affected source | Trust effect | Affected capability |
|---|---|---|---|
| `LAC-EV-001` | Cleared channel | `suppressed` | Capability of that channel |
| `LAC-EV-002` | Security (or audit source) | `degraded` | Process/logon auditing |
| `LAC-EV-003` | Security and System | `suppressed` when a confirmed Event Log stop is present | Channel continuity |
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

#### 4. Windows facts used in v0.1

All times are UTC. Event codes are decimal. Field names are case-sensitive in
XML but compared case-insensitively when normalizing.

##### 4.1 Event codes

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
- Event `1100` is written during normal shutdown as well as other service
  shutdowns. It suppresses Event Log source trust, but a normal shutdown remains
  a benign alternative; use a following gap and `6005` start as context, not as
  a prerequisite for suppression.
- Sysmon Event ID `1` may be filtered out by configuration. Absence is not proof
  of tampering; see `LAC-EV-009` alternatives.
- `4688` requires the Process Creation audit subcategory. Command line requires
  the separate "Include command line" policy. A missing command line is not a
  process gap.

##### 4.2 Audit subcategory GUIDs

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

##### 4.3 Configuration facts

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

The raw slug is computed as in `handbook.md#bundle-format` §5.3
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

##### 4.4 Activity facts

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

##### 4.5 Source facts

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

##### 4.5.1 Canonical source IDs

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

##### 4.6 Bundle facts

| Fact | Type | Meaning |
|---|---|---|
| `bundle.verified` | bool | All listed sources matched size and SHA-256 |
| `bundle.sources_total` | int | Manifest source count |
| `bundle.window_explicit` | bool | Manifest `window` present and valid |
| `window.start_utc` / `end_utc` | datetime | Effective window (explicit or inferred) |
| `window.duration_seconds` | int | End minus start |

---

#### 5. Window and coverage

##### 5.1 Window resolution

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

##### 5.2 Source span and coverage

For each continuity source:

- `first_utc`, `last_utc` from its events.
- `span_fraction = max(0, min(last, window.end) - max(first, window.start)) /
  (window.end - window.start)`.
- This is informational, not a trust score. A low span can be legitimate idleness
  or a shift-based host.

Do not equate `span_fraction < 1` with suppression. Use the expectation and gap
rules with cross-source activity.

##### 5.3 Coverage capabilities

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

##### 5.4 Event-limit partiality

The aggregate event limit retains the earliest events by
`(timestamp_utc, source_id, record_uid)`. `IngestedSource.events`,
`SourceStats.events`, and source event-count/time-span facts describe retained
events, not the number of records that might have existed in the source. Each
source from which valid events were omitted receives a source-specific warning
and LAC-EV-015. Collector metadata `collection_truncated: true` has the same
partial-source effect.

This state is distinct from a source that was not collected, malformed, or
suppressed. A limited source is degraded, not unavailable or suppressed.
Expectations whose applicability or result depends on incomplete event-derived
facts are indeterminate unless their positive evidence is already present.
Gap detection skips a limited stream, and Security/Sysmon disagreement is not
evaluated when either input is limited. A cap marker does not establish intent
and absence after a cap is not evidence that the event did not occur.

Collector cap metadata is optional in `lacuna.bundle/1`. An older bundle without
the marker remains analyzable, but its collector completeness cannot be inferred
from the missing metadata.

---

#### 6. Gap detection (LAC-EV-004)

A gap is an interval between consecutive events in a continuity source that is
large relative to that source's normal cadence **and** coincides with activity in
another source.

##### 6.1 Algorithm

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

##### 6.2 Why this is conservative

- Idle hosts have low event rates; a 6-hour quiet period is normal. Requiring
  another source to show activity prevents idle-host noise.
- A 6-hour gap on a busy domain controller is unusual; on a lab VM it may be
  normal. The report states the witness activity so the analyst can judge.
- Thresholds are defaults, documented, and exposed in `AnalysisOptions` for
  tests and advanced use. They are not configurable per finding in v0.1.

---

#### 7. Expectation catalog

##### 7.1 DSL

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
- If an event source has an `event_limit` or `collection_limit` warning, a
  missing expected event is `indeterminate`, not `unsatisfied`. Event-derived
  `applies_when`/fact-check inputs are likewise indeterminate. Positive evidence
  already present may satisfy an event-presence expectation.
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
  `handbook.md#findings` may escalate it: `LAC-EV-005` becomes `high` when the
  missing span is ≥ 24 h; `LAC-EV-009` becomes `high` when the Sysmon service
  stopped. Do not lower a finding below the catalog default without an explicit
  rule in the [findings contract](handbook.md#findings).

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

##### 7.2 Catalog (v0.1, 10 expectations)

###### EXP-PROC-4688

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

###### EXP-PS-4104-WINPS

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

###### EXP-PS-4104-CORE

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

###### EXP-SYSMON-1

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

###### EXP-SEC-RETENTION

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

###### EXP-SEC-END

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

###### EXP-SYS-END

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

###### EXP-AUDIT-PROC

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

###### EXP-COLLECT-SECURITY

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

###### EXP-COLLECT-CONFIG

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

##### 7.3 Adding an expectation

1. Add the YAML entry with a new unique `id` and version 1.
2. Add required facts; if a fact is new, update this document and the analysis
   agent's task. Do not invent facts at runtime.
3. Add a scenario fixture that makes it `satisfied`, `unsatisfied`, and
   `indeterminate`.
4. Map it to an existing finding ID or `null`. New finding IDs require a spec
   change.
5. Update `lacuna catalog --json` output tests.

---

#### 8. Corroboration (LAC-EV-010)

##### 8.1 Execution tuples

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

##### 8.2 Algorithm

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

##### 8.3 Why low volume

This finding is easy to over-produce. The threshold of 3 unmatched executions,
the audit-policy precondition, and the source-suppression check keep it
conservative. The report says "the sources disagree", not "one is tampered".

---

#### 9. Direct findings and their triggers

This section maps the non-expectation findings to evidence. Exact language and
payload fields are in `handbook.md#findings`.

##### 9.1 LAC-EV-001 — log cleared

- Security 1102 → affected channel Security.
- System 104 → parse payload for the cleared channel. If it names System,
  affected System; if it names another collected channel, affected that channel;
  if unknown, affected "non-Security channel" and System is only degraded.
- Evidence: clear event, subject user if available, last event before and first
  after (if any), gap duration.
- Severity critical for Security/System, high for other channels.
- Confidence high.
- Suppression: affected channel suppressed. Skip 005 for that channel.

##### 9.2 LAC-EV-003 — Event Log service interrupted

- 1100 in Security and 6006 in System.
- System 7036 only when its payload identifies `EventLog` or `Windows Event
  Log` and reports the service as stopped. A 7036 running state, a different
  service, 6005 start, or 7040 start-type change does not independently trigger
  this finding.
- A 1100/6006 followed by a 6005 within 10 minutes is consistent with a normal
  restart; confidence medium/low. If a gap > 1 h follows and another source is
  active, confidence high and severity high.
- Evidence: service event(s), nearest events, gap.
- Suppression: a confirmed stop event suppresses Security and System source
  trust for the analysis window, whether or not a separate gap finding is
  emitted. Normal shutdown/restart remains an alternative, not a clean result.

##### 9.3 LAC-EV-006 — timestamp anomaly

- Any event with `timestamp_utc > collected_utc + 300 s` (source collected time,
  else bundle created time) is anomalous.
- Also flag events with timestamps before `2000-01-01` only if the host build
  indicates a modern OS? Avoid; too speculative. v0.1 only future-vs-collection.
- One finding per source, count and up to 5 examples.
- Severity medium if > 1 h future, low if within 5 min–1 h.
- Confidence high for > 1 h, medium otherwise.
- Alternatives: VM snapshot/clock skew, collector clock, timestamp manipulation.

##### 9.4 LAC-EV-012 — channel readiness

- From channels JSON:
  - Security/System/Sysmon/PowerShell disabled at collection → medium.
  - Security/System max size < 20 MiB → low (hygiene).
  - Sysmon service absent but channel exists → low/info? Use 009 if service
    state says stopped; 012 for channel state only.
- One finding per channel/reason.
- Confidence high (configuration snapshot).
- Not proof of historical suppression; say "at collection time".

##### 9.5 LAC-EV-013 — parse failure

- Parser raises or returns warnings that skipped records, or a non-empty file
  yields zero events.
- Severity high for Security/System, medium otherwise.
- Evidence: source path, error type, first warning, skipped count.
- Trust: unavailable if zero events, degraded otherwise.
- Do not include raw malformed content in the report beyond a short escaped
  excerpt.

##### 9.6 LAC-EV-014 — integrity failure

- Hash/size mismatch, missing listed file, path escape, symlink, duplicate source
  ID, invalid manifest, unsupported schema.
- `verify` exits 3. `analyze` refuses unless `--allow-unverified`.
- With `--allow-unverified`: critical finding, affected source unavailable,
  analysis continues with verified sources. Report prominently states that
  conclusions are limited to verified sources.
- Evidence: expected/actual hash or size, path, error.
- Confidence high.

---

#### 10. Deduplication and ordering

##### 10.1 Instance IDs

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

##### 10.2 Deduplication

- Same `(finding_id, dedupe_key)` → merge: union evidence, keep max severity and
  max confidence.
- Different finding IDs are not merged, even if one explains another. The report
  may show cause and effect separately.
- Cap per finding type at 50 instances. Keep by severity desc, confidence desc,
  earliest evidence time asc, instance ID asc.
- Sort findings by severity desc, confidence desc, finding ID asc, earliest
  evidence time asc, instance ID asc.

---

#### 11. Confidence rubric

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

#### 12. Severity rubric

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

#### 13. ATT&CK mapping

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

#### 14. False-positive traps and required alternatives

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

#### 15. Limitations (v0.1)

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

#### 16. References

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

</details>

<a id="architecture"></a>
<details>
<summary>Architecture and versioned interfaces</summary>

### 03 — Architecture and Versioned Interfaces

**Status:** v0.1 interfaces preserved. Additive v0.1.1 changes are recorded in
`handbook.md#decisions` (ADR-016).

---

#### 1. Goals

1. **Offline, deterministic analysis** of an untrusted evidence bundle.
2. **Clear trust boundaries**: verify first, parse second, analyze third, render
   last.
3. **Parallelizable implementation**: source parsers, analyzers, and report
   writers are independent behind frozen protocols.
4. **Boring, testable Python**: stdlib first; three runtime dependencies; no
   database, server, async runtime, or plugin loader.
5. **Safe failure**: one malformed source degrades that source; it does not abort
   the investigation.
6. **Portable artifacts**: a bundle and a report are self-contained.

Non-goals: binary parsers, streaming over unbounded data, incremental analysis,
persistent state, multi-user access, network services. See
`roadmap.md`.

---

#### 2. System context

```mermaid
flowchart LR
    H[Windows host] -->|read-only exports| C[lacuna collect<br/>PowerShell 5.1]
    C --> B[(Lacuna bundle<br/>files + manifest)]
    E[Existing exports<br/>EVTX XML / auditpol / JSON] --> B
    B --> V[verify<br/>paths, hashes, schema]
    V --> I[ingest<br/>7 source kinds]
    I --> F[facts + event index]
    F --> X[expectations]
    F --> A[integrity / gap / corroboration]
    X --> R[findings + coverage]
    A --> R
    R --> O[JSON / Markdown / HTML]
```

The analyzer never contacts the host. The collector never analyzes. A bundle can
be produced by the bundled collector or by another tool that follows
`handbook.md#bundle-format`.

---

#### 3. Component view

```mermaid
flowchart TB
    subgraph CLI
      cli[cli.py]
      collect[collect.py]
    end
    subgraph Core
      model[model/*]
      security[security/*]
      util[util/*]
    end
    subgraph Ingest
      base_i[ingest/base.py]
      parsers[7 concrete parsers]
      orch[ingest/orchestrator.py]
    end
    subgraph Analyze
      base_a[analyze/base.py]
      facts[analyze/facts.py]
      integ[analyze/integrity.py]
      exp[analyze/expectations.py]
      corr[analyze/corroboration.py]
      cov[analyze/coverage.py]
      eng[analyze/engine.py]
    end
    subgraph Report
      base_r[report/base.py]
      jsonr[json_report.py]
      md[markdown.py]
      html[html.py]
    end
    cli --> model
    cli --> orch
    cli --> eng
    cli --> base_r
    collect --> model
    orch --> base_i
    base_i --> parsers
    parsers --> model
    parsers --> security
    eng --> base_a
    eng --> facts
    eng --> integ
    eng --> exp
    eng --> corr
    eng --> cov
    facts --> model
    base_r --> model
    jsonr --> base_r
    md --> base_r
    html --> base_r
    model --> security
    model --> util
```

**Dependency rules (enforced by review, not an import linter in v0.1):**

- `model` imports only stdlib, `security`, and `util`.
- `security` and `util` import only stdlib (plus `defusedxml` in `safe_xml`).
- `ingest` imports `model`, `security`, `util`; never `analyze`, `report`, or
  `cli`.
- `analyze` imports `model`, `security`, `util`, and the YAML catalog; never
  concrete parsers, report writers, or CLI.
- `report` imports `model`, `util`, and Jinja2; never `analyze`, `ingest`, or
  CLI.
- `cli` imports everything and is the only place that orchestrates I/O.
- `collect` imports stdlib and `model` only for manifest types; it never imports
  `analyze`.

---

#### 4. Repository layout

```text
pyproject.toml
uv.lock
.gitignore
.github/workflows/ci.yml
src/lacuna/
  __init__.py
  __main__.py
  cli.py
  collect.py
  errors.py
  catalog/
    expectations.yaml
  model/
    __init__.py
    bundle.py
    events.py
    artifacts.py
    facts.py
    ingest.py
    findings.py
    report.py
  ingest/
    __init__.py
    base.py
    registry.py
    orchestrator.py
    evtx_xml.py
    auditpol_csv.py
    channels_json.py
    host_json.py
    file_listing_json.py
    reg_text.py
    jsonl_events.py
  analyze/
    __init__.py
    base.py
    facts.py
    inventory.py
    integrity.py
    expectations.py
    corroboration.py
    coverage.py
    engine.py
    findings_catalog.py
  report/
    __init__.py
    base.py
    json_report.py
    markdown.py
    html.py
    templates/
      report.html.j2
  security/
    __init__.py
    limits.py
    paths.py
    safe_xml.py
    text.py
  util/
    __init__.py
    hashing.py
    ids.py
    time.py
project/tests/
  conftest.py
  fixtures/
    builders.py
    bundles/
      clean_minimal/
      clear_security/
    ingest/
    analyze/
  unit/
    model/
    ingest/
    analyze/
    report/
    security/
  integration/
    cli/
    golden/
    collector/
  perf/
  security/
collector/
  LacunaCollect.ps1
  README.md
```

Collector smoke tests are under `project/tests/collector/`. The handbook and
roadmap are under `project/docs/`; milestone ownership and status are kept in
the roadmap, and evidence reports are under `reports/`.

---

#### 5. Data flow

```mermaid
sequenceDiagram
    participant CLI
    participant B as load_bundle
    participant I as ingest_bundle
    participant E as analyze_bundle
    participant W as write_reports
    CLI->>B: path, limits
    B-->>CLI: LoadedBundle (verified) or exit 3
    CLI->>I: LoadedBundle, limits
    I-->>CLI: IngestedBundle (events, artifacts, facts, warnings)
    CLI->>E: LoadedBundle, IngestedBundle, AnalysisOptions
    E->>E: build facts, index, inventory
    E->>E: expectations + direct analyzers
    E->>E: dedupe, coverage, report model
    E-->>CLI: AnalysisReport
    CLI->>W: report, out_dir, formats
    W-->>CLI: paths
```

1. **Verify** paths, schema, hashes, sizes, symlinks, duplicate IDs. Fail closed.
2. **Ingest** each source independently. Parser errors become warnings and
   `LAC-EV-013`, not process aborts.
3. **Build facts** (inventory) from parsed sources: source stats, suppression,
   activity, configuration, bundle/window.
4. **Evaluate expectations** and run direct analyzers. Both read facts and the
   event index; neither writes global state.
5. **Finalize** findings: dedupe, instance IDs, severity/confidence ordering,
   per-type caps.
6. **Assess sources** from facts + finding trust effects.
7. **Build coverage** from capabilities and findings.
8. **Render** JSON, Markdown, HTML. Writers are pure functions returning strings;
   the CLI writes atomically.

---

#### 6. Frozen interfaces

These signatures are the contract. A0 creates them; A1/A2/A3 implement against
them. Type annotations are normative. `datetime` values are timezone-aware UTC.

##### 6.1 `model/events.py`

```python
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Mapping


@dataclass(frozen=True, slots=True)
class TimeWindow:
    start_utc: datetime | None
    end_utc: datetime | None
    explicit: bool


@dataclass(frozen=True, slots=True)
class EvidenceEvent:
    event_uid: str
    source_id: str
    source_kind: str
    timestamp_utc: datetime
    timestamp_raw: str
    channel: str | None
    provider: str | None
    event_code: int | None
    record_id: int | None
    record_uid: str
    computer: str | None
    user_sid: str | None
    user_name: str | None
    fields: Mapping[str, str]
    raw_ref: str
    parse_confidence: float = 1.0


@dataclass(frozen=True, slots=True)
class ParseWarning:
    source_id: str
    code: str
    message: str
    raw_ref: str | None
    severity: Literal["info", "warning", "error"]


@dataclass(frozen=True, slots=True)
class SourceStats:
    source_id: str
    events: int
    artifacts: int
    first_utc: datetime | None
    last_utc: datetime | None
    parse_errors: int
    warnings: int


class EventIndex:
    @classmethod
    def build(cls, events: tuple[EvidenceEvent, ...]) -> "EventIndex": ...
    def by_source(self, source_id: str) -> tuple[EvidenceEvent, ...]: ...
    def by_channel(self, channel: str) -> tuple[EvidenceEvent, ...]: ...
    def by_code(self, event_code: int) -> tuple[EvidenceEvent, ...]: ...
    def count(
        self,
        *,
        channel: str | None = None,
        event_code: int | None = None,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> int: ...
    def first(self, source_id: str) -> EvidenceEvent | None: ...
    def last(self, source_id: str) -> EvidenceEvent | None: ...
    def between(
        self,
        start: datetime,
        end: datetime,
        *,
        exclude_source: str | None = None,
    ) -> tuple[EvidenceEvent, ...]: ...
```

`EventIndex` uses case-insensitive channel lookup and exact event-code lookup.
It must return tuples sorted by `(timestamp_utc, source_id, record_uid)`. Queries
are O(1) or O(log n + result); no full scans in hot loops beyond construction.

##### 6.2 `model/bundle.py`

```python
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping


@dataclass(frozen=True, slots=True)
class SourceRef:
    id: str
    kind: str
    path: str
    sha256: str
    size: int
    origin: str
    collected_utc: datetime
    channel: str | None
    metadata: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class IntegrityIssue:
    source_id: str | None
    code: str
    message: str
    expected: str | None
    actual: str | None


@dataclass(frozen=True, slots=True)
class Manifest:
    schema: str
    bundle_id: str
    created_utc: datetime
    tool: Mapping[str, str]
    host: Mapping[str, Any]
    window: TimeWindow | None
    sources: tuple[SourceRef, ...]
    collection: Mapping[str, Any]
    raw_sha256: str
    raw: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class LoadedBundle:
    root: Path
    manifest: Manifest
    manifest_sha256: str
    verified: bool
    integrity_errors: tuple[IntegrityIssue, ...]


def load_bundle(
    path: Path,
    *,
    verify_hashes: bool = True,
    allow_unverified: bool = False,
    limits: Limits | None = None,
) -> LoadedBundle: ...
```

Behavior:

- `path` must be a directory containing `manifest.json`.
- Invalid schema/path/duplicate IDs/unknown source kinds: raise `BundleError`
  (exit 3).
- Hash/size mismatch: collect `IntegrityIssue`; raise `IntegrityError` (exit 3)
  unless `allow_unverified=True`.
- With `allow_unverified=True`, return a bundle with `verified=False` and all
  issues; analysis emits `LAC-EV-014` and treats affected sources as unavailable.
- `manifest.raw_sha256` and `LoadedBundle.manifest_sha256` are the SHA-256 of the
  raw `manifest.json` bytes. `Manifest.raw` is the parsed JSON for provenance
  display only.
- The loader ignores files not listed in the manifest but records a warning
  (`unlisted_file`) at the CLI/report level. It never reads them.

##### 6.3 `model/artifacts.py`

```python
@dataclass(frozen=True, slots=True)
class ArtifactRecord:
    artifact_id: str
    source_id: str
    kind: str  # v0.1: "prefetch_file"
    name: str
    path: str | None
    timestamp_utc: datetime | None
    attributes: Mapping[str, str]
```

`artifact_id` is deterministic: `sha256(f"{source_id}\x1f{kind}\x1f{path or name}")[:16]`.

##### 6.4 `model/facts.py`

```python
from dataclasses import dataclass
from datetime import datetime

FactValue = bool | int | float | str | datetime | tuple[str, ...] | None


@dataclass(frozen=True, slots=True)
class Fact:
    key: str
    value: FactValue
    source_id: str | None
    provenance: str
    priority: int


@dataclass(frozen=True, slots=True)
class FactConflict:
    key: str
    kept: Fact
    discarded: Fact


class FactStore:
    def get(self, key: str) -> FactValue | None: ...
    def get_fact(self, key: str) -> Fact | None: ...
    def require(self, key: str) -> Fact: ...
    def as_dict(self) -> Mapping[str, FactValue]: ...
    @property
    def conflicts(self) -> tuple[FactConflict, ...]: ...


def merge_facts(
    items: tuple[tuple[str, int, Mapping[str, FactValue]], ...],
) -> FactStore: ...
```

`items` is `(source_id, priority, facts)` in deterministic source-id order.
Higher priority wins. Ties keep the first item (lowest source id) and record a
`FactConflict`. Provenance is `source:<id>` for parser facts and
`derived:<analyzer>` for computed facts. `FactStore` is immutable.

Priorities: host JSON `30`; registry text `20`; channels JSON `20`; auditpol
`20`; event XML `10`; file listing `10`; JSONL `10`; derived facts `100` (they
override parser facts only for derived keys).

##### 6.5 `model/ingest.py`

```python
@dataclass(frozen=True, slots=True)
class IngestedSource:
    ref: SourceRef
    events: tuple[EvidenceEvent, ...]
    artifacts: tuple[ArtifactRecord, ...]
    facts: Mapping[str, FactValue]
    warnings: tuple[ParseWarning, ...]
    stats: SourceStats


@dataclass(frozen=True, slots=True)
class IngestedBundle:
    bundle: LoadedBundle
    sources: Mapping[str, IngestedSource]
    events: tuple[EvidenceEvent, ...]
    artifacts: tuple[ArtifactRecord, ...]
    facts: FactStore
    warnings: tuple[ParseWarning, ...]
```

##### 6.6 `ingest/base.py`

```python
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True, slots=True)
class ParseContext:
    source: SourceRef
    limits: Limits
    event_sink: Callable[[EvidenceEvent], None] | None = None


@dataclass
class ParseResult:
    events: list[EvidenceEvent] = field(default_factory=list)
    artifacts: list[ArtifactRecord] = field(default_factory=list)
    facts: dict[str, FactValue] = field(default_factory=dict)
    warnings: list[ParseWarning] = field(default_factory=list)


class Parser(Protocol):
    kind: str
    priority: int

    def parse(self, source: SourceRef, path: Path, ctx: ParseContext) -> ParseResult: ...
```

`ingest/registry.py`:

```python
PARSERS: dict[str, Parser] = {}


def register(parser: Parser) -> None: ...
def get_parser(kind: str) -> Parser: ...
```

A1 registers concrete parsers. Unknown kind → `BundleError` at verification time
(manifest lists an unsupported kind) or `LAC-EV-013` if encountered later.

`ingest/orchestrator.py`:

```python
def ingest_bundle(bundle: LoadedBundle, *, limits: Limits) -> IngestedBundle: ...
```

- Iterate manifest sources sorted by `id`.
- Call the parser for its kind with the resolved safe path and optional event sink.
- The sink bounds aggregate event-object retention to `Limits.events_total`, keeping
  the earliest events by `(timestamp_utc, source_id, record_uid)`.
- When a sink is supplied, a parser emits events to it instead of also storing
  them in `ParseResult.events`; callers without a sink retain the old behavior.
- Source events, statistics, and event-derived facts reflect retained events.
  Every source that lost valid events gets a source-specific `event_limit`
  warning and LAC-EV-015.
- Compute `SourceStats` after aggregate selection.
- Catch parser exceptions; already emitted events remain visible alongside an
  error warning, and analysis continues with other sources.
- Merge facts via `merge_facts`.

##### 6.7 `analyze/base.py`

```python
@dataclass(frozen=True, slots=True)
class AnalysisOptions:
    now_utc: datetime
    gap_min_seconds: int = 21_600
    gap_median_factor: float = 10.0
    gap_min_events: int = 10
    retention_slack_seconds: int = 3_600
    clock_future_tolerance_seconds: int = 300
    corroboration_tolerance_seconds: int = 120
    min_unmatched_executions: int = 3
    max_findings_per_type: int = 50
    limits: Limits = Limits()
    catalog_path: Path | None = None


@dataclass(frozen=True, slots=True)
class AnalysisContext:
    bundle: LoadedBundle
    ingested: IngestedBundle
    window: TimeWindow
    facts: FactStore
    index: EventIndex
    options: AnalysisOptions
    warnings: tuple[str, ...]


class Analyzer(Protocol):
    id: str

    def analyze(self, ctx: AnalysisContext) -> Iterable[FindingDraft]: ...
```

##### 6.8 `model/findings.py`

```python
from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingCategory(StrEnum):
    INTEGRITY = "integrity"
    COVERAGE = "coverage"
    CORROBORATION = "corroboration"
    CONFIGURATION = "configuration"
    COLLECTION = "collection"


class TrustEffect(StrEnum):
    SUPPRESSED = "suppressed"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    kind: str  # "event" | "artifact" | "fact" | "source" | "integrity"
    source_id: str | None
    ref: str
    timestamp_utc: datetime | None
    label: str
    excerpt: str | None


@dataclass(frozen=True, slots=True)
class FindingDraft:
    finding_id: str
    title: str
    category: FindingCategory
    severity: Severity
    confidence: Confidence
    summary: str
    why_it_matters: str
    evidence: tuple[EvidenceRef, ...]
    facts: Mapping[str, str]
    alternatives: tuple[str, ...]
    recommendations: tuple[str, ...]
    attack: tuple[str, ...]
    references: tuple[str, ...]
    affected_sources: tuple[str, ...]
    affected_capabilities: tuple[str, ...]
    trust_effect: TrustEffect | None
    dedupe_key: str


@dataclass(frozen=True, slots=True)
class Finding(FindingDraft):
    instance_id: str
    earliest_evidence_utc: datetime | None
```

Validation: `evidence` must be non-empty for every finding. The engine raises
`AnalysisError` if a draft has no evidence (this is a programming error, not a
data condition).

##### 6.9 `model/report.py`

```python
@dataclass(frozen=True, slots=True)
class ExpectationResult:
    id: str
    title: str
    status: str  # satisfied | unsatisfied | indeterminate | not_applicable
    reason: str
    expected: str
    found: str
    finding_instance_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class SourceAssessment:
    source_id: str
    kind: str
    channel: str | None
    state: str  # trusted | degraded | suppressed | unavailable
    reasons: tuple[str, ...]
    events: int
    first_utc: datetime | None
    last_utc: datetime | None
    parse_errors: int


@dataclass(frozen=True, slots=True)
class CoverageItem:
    capability: str
    state: str  # observed | partial | blind | not_collected
    sources: tuple[str, ...]
    limits: tuple[str, ...]  # finding instance IDs
    techniques: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ReportSummary:
    sources_total: int
    sources_by_state: Mapping[str, int]
    findings_total: int
    findings_by_severity: Mapping[str, int]
    blind_capabilities: tuple[str, ...]
    top_judgments: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AnalysisReport:
    schema: str
    tool_name: str
    tool_version: str
    generated_utc: datetime
    bundle_id: str
    manifest_sha256: str
    bundle_verified: bool
    window: TimeWindow
    host: Mapping[str, Any]
    summary: ReportSummary
    sources: tuple[SourceAssessment, ...]
    findings: tuple[Finding, ...]
    expectations: tuple[ExpectationResult, ...]
    coverage: tuple[CoverageItem, ...]
    method: Mapping[str, Any]
    warnings: tuple[str, ...]
```

##### 6.10 `analyze/engine.py`

```python
def analyze_bundle(
    bundle: LoadedBundle,
    ingested: IngestedBundle,
    *,
    options: AnalysisOptions,
) -> AnalysisReport: ...
```

The CLI owns `load_bundle` and `ingest_bundle` so it can print progress and map
exceptions to exit codes. The engine is pure: no I/O except reading the catalog
YAML, no wall clock, no writes.

##### 6.11 `report/base.py`

```python
class ReportWriter(Protocol):
    format: str

    def render(self, report: AnalysisReport) -> str: ...


def write_reports(
    report: AnalysisReport,
    out_dir: Path,
    formats: tuple[str, ...],
    *,
    bundle_root: Path,
) -> dict[str, Path]: ...
```

- Writes `report.json`, `report.md`, `report.html` atomically (`.tmp` then
  `os.replace`).
- Refuses an `out_dir` inside `bundle_root`.
- Returns paths in the requested format order.
- JSON is UTF-8, `ensure_ascii=False`, `sort_keys=True`, indent 2, trailing
  newline.
- HTML is UTF-8, self-contained, no external assets or scripts.
- Markdown is UTF-8, deterministic.

##### 6.12 `cli.py`

```python
def build_parser() -> argparse.ArgumentParser: ...
def main(argv: Sequence[str] | None = None) -> int: ...
```

`__main__.py` calls `raise SystemExit(main())`. `main` never calls
`sys.exit` itself; it returns an exit code. `argparse` usage errors exit 2 via a
custom `parser.error` path or by catching `SystemExit` in tests.

##### 6.13 `errors.py`

```python
EXIT_OK = 0
EXIT_USAGE = 2
EXIT_INVALID_BUNDLE = 3
EXIT_ANALYSIS_ERROR = 4
EXIT_FINDINGS = 10


class LacunaError(Exception):
    exit_code: int = 1


class UsageError(LacunaError):
    exit_code = EXIT_USAGE


class BundleError(LacunaError):
    exit_code = EXIT_INVALID_BUNDLE


class IntegrityError(BundleError):
    exit_code = EXIT_INVALID_BUNDLE


class AnalysisError(LacunaError):
    exit_code = EXIT_ANALYSIS_ERROR
```

Parser-level errors are not raised to the CLI; they become warnings/findings.

---

#### 7. Determinism and ordering

- Ingest sources in ascending `source.id`.
- Sort events by `(timestamp_utc, source_id, record_uid)`.
- Sort artifacts by `(timestamp_utc or datetime.min, source_id, artifact_id)`.
- Merge facts deterministically; record conflicts.
- Findings: dedupe by `(finding_id, dedupe_key)`, merge evidence, keep max
  severity/confidence; sort by severity desc, confidence desc, finding_id asc,
  earliest evidence asc, instance_id asc.
- Sources: sort by `source_id`.
- Expectations: sort by catalog order, then id.
- Coverage: fixed capability order.
- JSON `sort_keys=True`.
- No wall clock: `AnalysisOptions.now_utc` is the only time source. The CLI sets
  it from `--now` or `datetime.now(timezone.utc)`.
- No locale-dependent formatting: ISO 8601 UTC, `Z` suffix, microseconds
  truncated to 6 digits.
- No hash randomization dependence: never iterate a `set`/`dict` built from
  untrusted order without sorting.

---

#### 8. Error handling and exit codes

| Code | Constant | Meaning | When |
|---|---|---|---|
| `0` | `EXIT_OK` | Success | Analysis completed, no `--fail-on` threshold met |
| `2` | `EXIT_USAGE` | Bad arguments | argparse; missing required flag; invalid `--format` |
| `3` | `EXIT_INVALID_BUNDLE` | Bundle invalid | Bad manifest, path escape, hash mismatch, unsupported schema |
| `4` | `EXIT_ANALYSIS_ERROR` | Internal analysis failure | Unhandled exception in engine; programming error; catalog invalid |
| `10` | `EXIT_FINDINGS` | Findings at/above `--fail-on` | Only when `--fail-on` is set |

`verify`:

- `0`: no issues.
- `3`: any integrity/schema issue; prints a table of issues.
- `--json` prints a machine-readable verification result; still exits 3 on
  failure.

`analyze`:

- On `IntegrityError`, prints the issues and exits 3 unless
  `--allow-unverified`; with that flag, emits `LAC-EV-014` and continues.
- On unknown/unreadable source, emits `LAC-EV-013` and continues.
- On catalog error, exits 4 (a broken catalog is a tool defect).
- On `--fail-on high`, exits 10 if any finding severity ≥ high.

`collect`:

- `0`: bundle created or dry-run completed.
- `2`: bad arguments.
- `4`: collector failed; no partial bundle presented as complete.
- Non-Windows: exits 2 with "collect is supported on Windows only".

---

#### 9. Resource limits

Defaults in `security/limits.py`:

| Limit | Default | Enforcement |
|---|---|---|
| Manifest bytes | 1 MiB | before JSON parse |
| Source bytes | 512 MiB | before read/parse |
| Total source bytes | 2 GiB | during verification/ingest |
| Events per source | 1,000,000 | parser retains at most N valid events and warns on the next |
| Events total | 1,000,000 | bounded selector retains earliest events by timestamp/source/record ID; each affected source gets a warning and LAC-EV-015 |
| Field chars | 8,192 | truncate with warning |
| Fields per event | 512 | ignore extra with warning |
| Line chars (JSONL/CSV) | 1 MiB | skip line with warning |
| Findings retained | 500 | engine cap after per-type cap |
| Evidence refs per finding | 10 | analyzer cap |
| Excerpt chars | 300 | sanitizer |
| XML nesting | 128 | safe parser rejects deeper |

CLI flags `--max-events` and `--max-source-mb` override the first two totals for
power users; the defaults are used by tests. Limits are not a security boundary
against a hostile local user with a huge disk, but they bound accidental resource
exhaustion.

---

#### 10. Performance model

- **XML**: `defusedxml.ElementTree.iterparse`, clear elements after use. Do not
  build a DOM for the whole file.
- **Events**: store compact frozen dataclasses with fields maps; avoid copying
  strings; cap fields.
- **Index**: one dict by source, one by normalized channel, one by event code.
  Build once.
- **Gap detection**: sort per source, one pass. O(n log n).
- **Corroboration**: bucket by normalized basename + minute; O(n + matches).
- **Report**: one pass over findings; cap evidence.
- **Target**: 100k events, 7 sources, < 10 s, < 1 GiB RSS on the development
  machine. A 1M-event bundle may take proportionally longer; it is allowed, not
  promised.

No threads or async in v0.1. Determinism is more valuable than parallel parsing.

---

#### 11. Security architecture

Trust boundaries:

1. **Bundle is untrusted input.** It may be crafted to exploit the parser, escape
   paths, exhaust memory, inject HTML, or forge provenance.
2. **Collector output is untrusted after collection.** Hashes prove integrity
   since collection, not truthfulness at collection.
3. **Host snapshot is point-in-time.** A compromised host can lie consistently.

Controls:

- `security/paths.py`: manifest path validation and safe join; reject absolute
  paths, `..`, backslashes in manifest paths, control characters, trailing
  dots/spaces, Windows reserved names, symlinks/reparse points, and path escapes.
  Case-insensitive collision check.
- `security/safe_xml.py`: `defusedxml` only; reject DTD/entities; size and depth
  limits; no network.
- `security/limits.py`: constants above.
- `security/text.py`: strip ANSI/control characters; truncate excerpts; no
  terminal escape injection.
- Report: Jinja2 autoescape for HTML; CSP meta; no scripts; escape every dynamic
  value; no external assets. Markdown escapes table pipes and backticks.
- No `eval`, `exec`, `pickle`, `yaml.load`, `subprocess` with bundle content, or
  dynamic imports from bundle data.
- Atomic writes; refuse output inside the bundle.
- Hash verification fail-closed.

Full threat model and tests: `handbook.md#security`.

---

#### 12. Extension points

| Extension | Contract | Required changes |
|---|---|---|
| New source kind | Implement `Parser`, register, add bundle docs and tests | `ingest/`, [bundle contract](handbook.md#bundle-format), `project/tests/` |
| New expectation | Add YAML + facts; no code if facts exist | `catalog/expectations.yaml`, handbook, `project/tests/` |
| New finding | Add constant/metadata + analyzer + spec; new ID requires owner approval | `analyze/`, [findings contract](handbook.md#findings), `project/tests/` |
| New report format | Implement `ReportWriter`; register in `write_reports` | `report/`, CLI, tests |
| Binary EVTX parser | New parser kind `evtx_binary`; no analyzer changes | `ingest/`, deps approval, fixtures |
| Claim verification | New analyzer consuming an external claim file; no v0.1 changes | future |

Do not build a plugin loader or dynamic entry-point system in v0.1.

---

#### 13. Tooling

`pyproject.toml`:

- Build backend: `hatchling`.
- `requires-python = ">=3.11"`.
- Runtime deps: `defusedxml>=0.7,<1`, `PyYAML>=6,<7`, `Jinja2>=3.1,<4`.
- Dev deps (dependency group `dev`): `pytest`, `pytest-cov`, `hypothesis`,
  `jsonschema`, `ruff`, `mypy`, `types-PyYAML`.
- Entry point: `lacuna = "lacuna.cli:main"`.
- Package data: `lacuna/catalog/*.yaml`, `lacuna/report/templates/*.j2`.
- Ruff: line length 100, target `py311`, select `E,F,I,UP,B,SIM`.
- Mypy: `python_version = "3.11"`, `disallow_untyped_defs = true`,
  `warn_return_any = true`, `no_implicit_optional = true`,
  `check_untyped_defs = true`; exclude `tests`.
- Pytest: `testpaths = ["tests"]`, `addopts = "-ra"`, markers `windows`,
  `slow`, `security`, `perf`.

CI: GitHub Actions, Ubuntu + Windows, Python 3.11 and 3.13; `uv sync --dev`,
`ruff check`, `mypy src`, `pytest -q`; Windows collector dry-run smoke.

---

#### 14. Architectural decisions not to revisit

- No database. Reports are built in memory; bundles are capped.
- No async. Parsing is CPU/IO sequential; determinism and simplicity win.
- No binary parsers in v0.1. Text exports are the compatibility boundary.
- No server. The HTML report is static.
- No LLM. The analysis must be deterministic and auditable.
- No numeric trust score. States and reasons only.
- No claim-level engine in v0.1. Source trust first.

See `handbook.md#decisions` for context and alternatives.

</details>

<a id="bundle-format"></a>
<details>
<summary>Bundle format and source schemas</summary>

### 04 — Bundle Format and Source Schemas

**Status:** `lacuna.bundle/1` remains supported. Optional event-source metadata
now records collector truncation; see §1.3. A bundle remains untrusted input.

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

#### 1. Manifest

`manifest.json` is UTF-8 JSON (BOM tolerated), maximum 1 MiB, object at the root.

##### 1.1 Schema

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

##### 1.2 Field rules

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

##### 1.3 Source entry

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
| `metadata` | no | object | Free-form. For event sources, the optional collector fields `record_count` (non-negative int), `max_events_per_channel` (positive int), and `collection_truncated` (bool) are validated when present. |

For collector-produced event sources, `record_count` is the number of XML events
written, `max_events_per_channel` is the configured bound, and
`collection_truncated` is true only when a bounded `N+1` query observes an
additional event beyond the `N` written. A false value records that no extra
event was observed by that query; it does not prove the underlying channel had
no other events outside the query window or that collection was exhaustive.
Old manifests may omit these fields and are not assumed complete.
When both count and maximum are present, `record_count` cannot exceed the maximum.
If `collection_truncated` is true and both numbers are present, the count must
equal the maximum. These checks validate consistency, not source truthfulness.
The marker is source-specific. It is not a missing-source entry: the source
exists but contains only a bounded subset.

##### 1.4 Missing-source entry

Used when a collector could not produce a source. It is evidence of a collection
gap, not an error in the manifest.

| Field | Required | Type | Rules |
|---|---|---|---|
| `source_id` | no | string | Expected source id. |
| `kind` | no | string | Expected kind. |
| `channel` | no | string | Channel name if applicable. |
| `reason` | yes | string | `channel_not_found`, `channel_disabled`, `access_denied`, `collection_error`, `not_requested`, `unsupported`. |
| `detail` | no | string | Human-readable context; max 1,024 chars; escaped in reports. |

##### 1.5 Validation order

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

##### 1.6 Manifest hash

`manifest_sha256` is the SHA-256 of the raw `manifest.json` bytes. It is included
in the report so another analyst can confirm they analyzed the same manifest.
It is **not** a signature. v0.1 does not sign bundles; see `handbook.md#risks`.

---

#### 2. Source kinds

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

##### 2.1 Canonical source IDs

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

#### 3. `evtx_xml`

##### 3.1 Encoding and shape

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

##### 3.2 Extraction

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

##### 3.3 Ordering

Events are sorted after parsing by `(timestamp_utc, source_id, record_uid)`.
Record IDs are not assumed monotonic; a non-monotonic stream is noted in the
source assessment but does not produce a finding in v0.1.

---

#### 4. `auditpol_csv`

##### 4.1 Encoding and shape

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

##### 4.2 Facts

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

#### 5. `channels_json`

##### 5.1 Shape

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

##### 5.2 Rules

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

##### 5.3 Facts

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

#### 6. `host_json`

##### 6.1 Shape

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

##### 6.2 Rules and facts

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

#### 7. `file_listing_json`

##### 7.1 Shape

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

##### 7.2 Rules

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

#### 8. `reg_text`

##### 8.1 Encoding and shape

Standard `reg export` text, typically UTF-16LE with BOM. UTF-8 is also accepted.
The parser:

- Reads the `Windows Registry Editor Version 5.00` header (or `REGEDIT4`).
- Recognizes `[HKEY...]` keys and `"Name"=value` lines.
- Supports `dword:`, `qword:`, `"string"`, and `hex:` values for the whitelisted
  keys; other types are ignored with an info warning.
- Ignores keys outside the whitelist without warning (the export can be broad).
- Handles line continuations (`\`) for hex values.

##### 8.2 Whitelist and facts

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

#### 9. `jsonl_events`

##### 9.1 Shape

One UTF-8 JSON object per line. Blank lines ignored. Maximum line length 1 MiB.

```json
{"timestamp_utc":"2026-11-29T10:15:30Z","channel":"Security","provider":"Microsoft-Windows-Security-Auditing","event_code":4688,"record_id":2814,"computer":"WS-01","user":"analyst","fields":{"NewProcessName":"C:\\Windows\\System32\\rundll32.exe","CommandLine":"rundll32.exe example.dll,Entry"}}
```

##### 9.2 Rules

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

#### 10. Timestamps, encoding, and normalization

##### 10.1 Timestamps

- Accept ISO 8601 with `Z` or `+00:00`; require a timezone; convert to UTC.
- Up to 7 fractional digits; truncate to microseconds for `datetime`; keep
  `timestamp_raw` for evidence.
- Reject naive datetimes.
- Report formatting: `YYYY-MM-DDTHH:MM:SSZ` (seconds; no fractional part).
  Evidence excerpts may include the raw timestamp.
- A source `collected_utc` earlier than an event timestamp is anomalous
  (`LAC-EV-006`), not a parse error.

##### 10.2 Encoding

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

##### 10.3 Field normalization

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

#### 11. Bundle examples

##### 11.1 Clean minimal

```text
project/tests/fixtures/bundles/clean_minimal/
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

##### 11.2 Tampered

Any copy of a valid bundle with one source byte changed. `verify` exits 3 with
`hash_mismatch`; `analyze` refuses unless `--allow-unverified`, which emits
`LAC-EV-014` and treats the affected source as unavailable.

---

#### 12. Limits and failure behavior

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

</details>

<a id="findings"></a>
<details>
<summary>Findings, language, and report schema</summary>

### 05 — Findings, Language, and Report Schema

**Status:** v0.1 finding IDs remain stable; LAC-EV-015 is an additive v0.1.1
finding for explicit event truncation.
**Companion:** `handbook.md#domain-model` defines the reasoning; this document defines
the output.

---

#### 1. Rules

1. Every finding has at least one evidence reference.
2. Every finding states what it does **not** establish and at least one benign
   alternative when one exists.
3. Severity is investigation impact, not attacker severity.
4. Confidence follows `handbook.md#domain-model` §11. Absence-based findings are at most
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

#### 2. Severity and confidence

##### 2.1 Severity

| Value | Meaning |
|---|---|
| `critical` | Core evidence is destroyed or unverifiable; conclusions spanning it are unsafe. |
| `high` | A major capability is blind or a required source is missing for the window. |
| `medium` | Partial degradation, ambiguity, or readiness issue inside the window. |
| `low` | Hygiene/readiness outside the window; minor parsing issue. |
| `info` | Observation with no trust impact. |

##### 2.2 Confidence

| Value | Meaning |
|---|---|
| `high` | Direct, specific evidence from an intact source; no unresolved benign explanation fits all facts. |
| `medium` | Direct evidence with a plausible benign explanation, or a single-source inference, or point-in-time configuration. |
| `low` | Inference from absence/timing, weak artifact, conflicting sources, or clock uncertainty. |

`indeterminate` is an expectation status, not a finding confidence.

---

#### 3. Finding object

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

#### 4. Finding catalog

##### LAC-EV-001 — Security or system event log was cleared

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

##### LAC-EV-002 — Audit policy was weakened or disabled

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

##### LAC-EV-003 — Event Log service was interrupted

| Field | Value |
|---|---|
| Category | `integrity` |
| Default severity | `high` if a gap follows; `medium` otherwise |
| Default confidence | `high` with a gap; `medium` for a normal shutdown pattern |
| Trust effect | `suppressed` when a confirmed Event Log stop event is present |
| ATT&CK | `T1562.002` |
| Dedupe key | `"eventlog:{state}:{timestamp}"` |

**Triggers**

- Security `1100` (Event Log service shut down).
- System `6006` (service stopped); `6005` (started) is context only.
- System `7036` only for `EventLog` or `Windows Event Log` with state `stopped`.
  A running state or `7040` start-type change is not an interruption trigger.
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

##### LAC-EV-004 — Unexplained telemetry gap

| Field | Value |
|---|---|
| Category | `coverage` |
| Default severity | `medium`; `high` if duration ≥ 24 h and witnesses ≥ 10 |
| Default confidence | `medium`; `low` if clock anomalies affect the source |
| Trust effect | `degraded` |
| ATT&CK | `T1070` |
| Dedupe key | `"{source_id}:gap:{start}:{end}"` |

**Triggers**

- Algorithm in `handbook.md#domain-model` §6.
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

##### LAC-EV-005 — Evidence does not cover the investigation window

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

##### LAC-EV-006 — Event timestamps are inconsistent with collection time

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

##### LAC-EV-007 — Process creation telemetry is missing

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

##### LAC-EV-008 — PowerShell script block telemetry is missing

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

##### LAC-EV-009 — Sysmon telemetry was interrupted or disabled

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

##### LAC-EV-010 — Execution evidence disagrees across sources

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
- Algorithm in `handbook.md#domain-model` §8.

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

##### LAC-EV-011 — Expected evidence source was not collected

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

##### LAC-EV-012 — Evidence channel is disabled or undersized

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

##### LAC-EV-013 — Evidence source could not be parsed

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
- Event-count bounds are reported separately by LAC-EV-015. Field-level
  truncation remains an explicit parser warning.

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

##### LAC-EV-014 — Bundle integrity verification failed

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

##### LAC-EV-015 — Event source reached a collection or analysis limit

| Field | Value |
|---|---|
| Category | `collection` |
| Default severity | `high` for Security/System; `medium` otherwise |
| Default confidence | `high` for an explicit bound marker |
| Trust effect | `degraded` for the affected source |
| ATT&CK | — |
| Dedupe key | `"{source_id}:event-limit"` |

**Triggers**

- The parser reached its per-source event limit.
- The aggregate analysis limit omitted valid events from this specific source.
- Collector metadata has `collection_truncated: true`.

**Evidence**

- A source-level parser warning or the source's collector metadata.
- Retained event count and source identifier.

**Summary template**

> {source} retained {count} events but reached a configured limit: {detail}.
> Events may be omitted.

**Why it matters**

> A bounded source cannot establish that activity outside its retained subset
> was absent. The limit does not establish intentional suppression or malicious
> activity.

**Alternatives**

- A high-volume channel reached a deliberately conservative bound.
- The collector or analysis configuration limited the retained time span.

**Recommendations**

- Recollect a narrower time window or raise the applicable limit.
- Use independent telemetry before interpreting missing events.

**Do not**

- Treat an omitted event as evidence of suppression or intent.
- Emit absence-based findings from the limited source when the missing event
  could have fallen outside the retained subset; report that expectation as
  `indeterminate`.

---

#### 5. Expectation-to-finding map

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

#### 6. Report JSON schema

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
    "limitations": ["Heuristic rules; see handbook.md#domain-model §15."]
  },
  "warnings": []
}
```

`sources_by_state` always includes all four states and
`findings_by_severity` always includes all five severities, with `0` for absent
values. This keeps the JSON schema stable for consumers. When the window cannot
be resolved, `bundle.window.start_utc` and `.end_utc` are `null` and
`.explicit` is `false`; expectations that need a window are `indeterminate`.

##### 6.1 Source states and reason codes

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
- `event_limit_reached`

`event_limit_reached` accompanies `LAC-EV-015` when a per-source or aggregate
event limit omits otherwise valid events from a source. It marks that source as
degraded because its event data is incomplete; it does not assert an observed
telemetry gap or a suppression event.

A source may have multiple reasons. The state is the worst.

##### 6.2 Expectation statuses

- `satisfied`: evidence exists or the fact comparison holds.
- `unsatisfied`: applies, evidence/condition absent; may emit a finding.
- `indeterminate`: required fact/source missing, or the source is suppressed;
  reason explains.
- `not_applicable`: the `applies_when` conditions are false.

##### 6.3 Coverage states

- `observed`: at least one source provides the capability, no suppression.
- `partial`: the capability is provided but at least one relevant source is
  degraded/incomplete.
- `blind`: all expected sources are absent, suppressed, or empty despite activity.
- `not_collected`: no source for the capability was collected.

`limits` lists finding instance IDs that explain/limit the state.

##### 6.4 Top judgments

Up to 3, derived deterministically from the sorted findings:

1. If findings exist, take the first up to 3 and format
   `"{severity}: {summary}"` truncated to 200 chars.
2. If no findings, emit exactly one:
   `"No evidence-trust findings were produced. This report does not establish that the host is clean."`
3. Never include a conclusion that is not in a finding.

##### 6.5 Method and limits

`method` is required. It records the catalog version/hash, options, limits, and
the domain limitations. It does not include the analyst's bundle/output paths,
usernames from the analyst's machine, or environment variables. Host-internal
evidence paths (for example `C:\Windows\Prefetch\...`) may appear in evidence or
facts and must be escaped. Do not include wall-clock values other than
`generated_utc`.

---

#### 7. Report rendering

##### 7.1 Markdown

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

##### 7.2 HTML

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

##### 7.3 Console

- Summary only. Files are the deliverable.
- Top 3 judgments, counts, and output paths.
- No color-only meaning; labels accompany color.
- Sanitize evidence strings (strip ANSI/control characters).
- If no findings: print "No trust findings." followed by "This does not establish
  that the host is clean."
- If `--fail-on` triggers: print a clear line and exit 10.

---

#### 8. Language guide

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

#### 9. Deduplication and caps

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

#### 10. Test obligations

For every finding ID:

1. A scenario that produces it with the expected severity/confidence.
2. A clean scenario that does not produce it.
3. A malformed/indeterminate scenario where it must not fire.
4. An evidence assertion: every finding has ≥ 1 ref; excerpts are ≤ 300 chars;
   HTML escapes `<script>`.
5. A determinism assertion: same `--now` → same instance IDs and bytes.

See `handbook.md#testing` for the fixture matrix.

</details>

<a id="cli-and-report-ux"></a>
<details>
<summary>CLI and report UX</summary>

### 06 — CLI and Report UX

**Status:** frozen for v0.1. A3 implements this surface; A0 provides the
skeleton. The CLI is the only component that orchestrates I/O and exit codes.

---

#### 1. Invocation

```text
lacuna [--debug] [--no-color] <command> [options]

Commands:
  verify    Verify a bundle's manifest, paths, sizes, and hashes
  sources   Run analysis and print the source-trust inventory
  analyze   Analyze a bundle and write JSON/Markdown/HTML reports
  explain   Explain one finding from an existing report
  catalog   Print the expectation and finding catalogs
  collect   Collect a read-only bundle on Windows
  version   Print the version

Global options:
  --debug       Print a traceback on internal errors (exit 4 only)
  --no-color    Disable ANSI color (also honors NO_COLOR)
  --version     Print version and exit
  -h, --help    Show help
```

- `--debug` and `--no-color` must appear before the subcommand.
- `lacuna --version` and `lacuna version` print `lacuna 0.1.0` (or the current
  version).
- Help text includes the examples from this document.
- Unknown commands/options → usage error, exit `2`.
- Errors go to stderr; machine-readable output goes to stdout; report files go
  to disk.
- No progress bars or spinners. The output must be reproducible.

---

#### 2. `verify`

```text
lacuna verify BUNDLE [--json]
```

Checks:

1. `manifest.json` exists, parses, and matches schema `lacuna.bundle/1`.
2. Source IDs, kinds, paths, size limits, and path containment are valid.
3. Every listed file exists, is a regular file, has the declared size, and
   matches SHA-256.
4. No symlink/reparse escape, no case-insensitive path collision.

Does not parse event content. Does not run analysis.

Exit codes: `0` clean, `3` any issue, `2` usage.

##### Text output — clean

```text
Bundle: case-042
Schema: lacuna.bundle/1
Host:   WS-01
Window: 2026-11-23T00:00:00Z .. 2026-11-30T00:00:00Z (explicit)
Manifest SHA-256: 9f2c1d...e7
Sources: 8 (8 verified)
Result: OK
```

##### Text output — failure

```text
Bundle: case-042
Sources: 8 (7 verified, 1 failed)
FAIL  evtx-security  hash mismatch
      expected  3f7a...
      actual    9b21...
Result: FAILED
Hint: if this is a lab copy, analysis can continue with --allow-unverified;
      the affected source will be reported as untrusted (LAC-EV-014).
```

Exit `3`.

##### JSON output

```json
{
  "schema": "lacuna.verify/1",
  "bundle_id": "01JQ8Z...",
  "manifest_sha256": "9f2c...",
  "verified": false,
  "issues": [
    {
      "source_id": "evtx-security",
      "code": "hash_mismatch",
      "message": "SHA-256 does not match the manifest",
      "expected": "3f7a...",
      "actual": "9b21..."
    }
  ]
}
```

JSON mode still exits `3` on failure. No report files are written.

---

#### 3. `sources`

```text
lacuna sources BUNDLE [--json] [--allow-unverified] [--now ISO8601]
                       [--catalog PATH] [--max-events N] [--max-source-mb N]
```

Runs the full analysis pipeline (verify, ingest, analyze) and prints only the
source inventory. It exists so an analyst can inspect trust state without
opening the report. It is not a faster path; it uses the same engine.

Exit codes: `0` success, `3` bundle invalid/unverified without the flag, `4`
internal error. Findings do not change the exit code.

##### Text output

```text
Bundle: case-042 (verified)
Host:   WS-01
Window: 2026-11-23T00:00:00Z .. 2026-11-30T00:00:00Z

SOURCE                 KIND             CHANNEL                                  STATE        EVENTS  FIRST                 LAST                  ERRORS
evtx-security          evtx_xml         Security                                 suppressed     1200  2026-11-23T00:00:01Z  2026-11-29T02:11:07Z       0
evtx-system            evtx_xml         System                                   trusted        8421  2026-11-23T00:00:02Z  2026-11-29T23:59:58Z       0
evtx-sysmon            evtx_xml         Microsoft-Windows-Sysmon/Operational     trusted       90211  2026-11-23T00:00:03Z  2026-11-29T23:59:59Z       0
...
```

Reasons for a non-trusted state are printed after the table:

```text
evtx-security: suppressed (clear_event:1102)
evtx-powershell: degraded (powershell_gap)
```

##### JSON output

Schema `lacuna.sources/1`:

```json
{
  "schema": "lacuna.sources/1",
  "bundle_id": "01JQ8Z...",
  "manifest_sha256": "9f2c...",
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
  ]
}
```

---

#### 4. `analyze`

```text
lacuna analyze BUNDLE -o DIR
                  [--format json,md,html]
                  [--now ISO8601]
                  [--fail-on none|low|medium|high|critical]
                  [--allow-unverified]
                  [--catalog PATH]
                  [--max-events N]
                  [--max-source-mb N]
```

- `BUNDLE` is a directory containing `manifest.json`.
- `-o/--out` is required. It is created if missing.
- `--format` is a comma-separated subset of `json,md,html`, default
  `json,md,html`. Duplicates are ignored; order is preserved for the "Wrote"
  line. Empty/invalid → exit `2`.
- `--now` sets `generated_utc` and is the only wall-clock input. It must be an
  ISO 8601 timestamp with a timezone; naive timestamps → exit `2`. Default:
  current UTC.
- `--fail-on` defaults to `none`. If set, exit `10` when any finding severity is
  at or above the threshold. `none` never triggers exit 10.
- `--allow-unverified` continues after hash/size failures, emits `LAC-EV-014`,
  and marks affected sources `unavailable`.
- `--catalog` overrides the built-in expectation catalog. A malformed catalog is
  a tool/config error, exit `4`.
- `--max-events` overrides the total event cap; analysis retains the earliest
  events across sources by timestamp/source/record ID. A source that loses events
  is degraded and reported as LAC-EV-015. `--max-source-mb` overrides the
  per-source size cap. Values must be positive integers.
- The output directory must not be inside the bundle. Refuse with exit `2`.
- Existing report files are overwritten atomically; other files are untouched.

##### Text output

```text
Lacuna 0.1.0 — evidence trust assessment
Bundle: case-042 (id 01JQ8Z..., verified)
Host:   WS-01
Window: 2026-11-23T00:00:00Z .. 2026-11-30T00:00:00Z (explicit)
Sources: 8 | trusted 4 | degraded 2 | suppressed 1 | unavailable 1
Findings: 5 | critical 1 | high 2 | medium 2 | low 0 | info 0

Top judgments:
  1. [critical] Security event log was cleared at 2026-11-29T02:11:07Z ...
  2. [high] Process Creation auditing is enabled and 42 Sysmon events ...
  3. [medium] No Security events were recorded between 2026-11-28 ...

Blind capabilities: process_execution, powershell_execution
Wrote: out/report.json, out/report.md, out/report.html
```

No findings:

```text
Findings: 0
No trust findings were produced.
This report does not establish that the host is clean.
Wrote: out/report.json, out/report.md, out/report.html
```

`--fail-on` triggered:

```text
... summary ...
FAIL: 1 finding at or above 'high' (--fail-on high)
Wrote: out/report.json, out/report.md, out/report.html
```

Exit `10`.

##### Human report

`report.md` and `report.html` follow `handbook.md#findings` §7. The HTML file is
self-contained: no scripts, no external CSS/fonts/images; documentation links
only. CSP meta is mandatory. Every dynamic value is escaped.

##### Reproduction

The report's "Reproduction" section prints:

```bash
lacuna analyze <bundle-name> -o <out-dir> --now 2026-11-30T12:00:00Z
```

Use relative names, not absolute local paths.

---

#### 5. `explain`

```text
lacuna explain REPORT.json INSTANCE_ID [--json]
```

Reads an existing `report.json`; does not need the bundle. Prints one finding in
full. `INSTANCE_ID` is the exact `LAC-EV-XXX:hash` string from the report.
Unknown ID or invalid report → exit `2` with a clear message. This command is
read-only.

##### Text output

```text
LAC-EV-001:9c1f4a2b7d10 — Security event log was cleared
Severity: critical | Confidence: high | Category: integrity
Affected sources: evtx-security
Trust effect: suppressed (log_integrity, process_execution, logon_activity)

Summary
  The Security event log was cleared at 2026-11-29T02:11:07Z ...
Why it matters
  A cleared log cannot support conclusions about the period it covered. ...
Evidence
  [event] 2026-11-29T02:11:07Z  evtx-security  2f9c1d0e8a7b6c5d
          Security 1102 (log cleared)
          SubjectUserName=analyst; SubjectDomainName=WS-01
Facts
  channel: Security
  previous_event_utc: 2026-11-29T02:10:58Z
Alternatives
  - Authorized log maintenance or retention action.
  - ...
Recommendations
  - Collect the same window from WEF, SIEM, or EDR ...
ATT&CK
  T1070.001
References
  https://learn.microsoft.com/...
```

##### JSON output

Prints the finding object from the report (same shape as `handbook.md#findings`
§3), with no wrapper. Exit `0`.

---

#### 6. `catalog`

```text
lacuna catalog [--json] [--catalog PATH]
```

Prints the expectation catalog and the finding types with their versions. No
bundle is needed. A custom `--catalog` is validated; malformed → exit `4`.

##### Text output

```text
Catalog: lacuna.expectations/1 (version 1, sha256 4a1f...)
Expectations (10)
  EXP-PROC-4688       event_presence   -> LAC-EV-007   Process creation auditing yields 4688
  EXP-PS-4104-WINPS   event_presence   -> LAC-EV-008   Windows PowerShell script block logging yields 4104
  ...
Finding types (14)
  LAC-EV-001  critical  integrity      Security or system event log was cleared
  ...
```

##### JSON output

Schema `lacuna.catalog/1`:

```json
{
  "schema": "lacuna.catalog/1",
  "catalog_version": "1",
  "catalog_sha256": "4a1f...",
  "expectations": [
    {
      "id": "EXP-PROC-4688",
      "kind": "event_presence",
      "title": "...",
      "finding": "LAC-EV-007"
    }
  ],
  "findings": [
    {
      "id": "LAC-EV-001",
      "title": "Security or system event log was cleared",
      "category": "integrity",
      "default_severity": "critical",
      "default_confidence": "high"
    }
  ]
}
```

---

#### 7. `collect`

```text
lacuna collect --out DIR --start ISO8601 --end ISO8601
               [--channels LIST]
               [--max-events-per-channel N]
               [--dry-run]
```

Windows only. Wraps `collector/LacunaCollect.ps1` with a fixed, read-only
argument list. `--channels` is a comma-separated list of channel names; the
default is:

```text
Security,System,Microsoft-Windows-Sysmon/Operational,Microsoft-Windows-PowerShell/Operational,PowerShellCore/Operational,Microsoft-Windows-Windows Defender/Operational
```

- `--start`/`--end` must be ISO 8601 with timezone, `start < end`.
- `--out` must not exist with a non-empty manifest; the collector refuses to
  overwrite an existing bundle. It may create the directory.
- `--max-events-per-channel` default 200000, positive integer.
- Every exported event source records `record_count`, the configured
  `max_events_per_channel`, and a `collection_truncated` boolean. The collector
  probes one event beyond the limit; a reached limit is not treated as a complete
  collection.
- `--dry-run` prints the plan and creates no files.
- The CLI passes arguments as an array to PowerShell; never concatenates bundle
  or user strings into a command line.
- On non-Windows, exit `2` with "collect is supported on Windows only".
- The collector never clears logs, changes services/registry, or executes bundle
  content.

##### Dry-run output

```text
Collector plan (dry run)
  Output:   C:\cases\host-01
  Window:   2026-11-23T00:00:00Z .. 2026-11-30T00:00:00Z
  Channels: Security, System, Microsoft-Windows-Sysmon/Operational, ...
  Would write: manifest.json, sources/evtx-security.xml, sources/evtx-system.xml, ...
  Would record missing channels in collection.missing.
  No files were written.
```

##### Collection output

```text
Collecting host WS-01 ...
  Security: 18422 events -> sources/evtx-security.xml
  System: 8421 events -> sources/evtx-system.xml
  Microsoft-Windows-Sysmon/Operational: 90211 events -> sources/evtx-sysmon.xml
  PowerShellCore/Operational: channel not found (recorded as missing)
  ...
  manifest.json (sha256 9f2c...)
Bundle written: C:\cases\host-01
Next: lacuna verify C:\cases\host-01
```

Partial collection exits `0` if a valid manifest was written, with warnings.
Total failure (no manifest) exits `4`.

---

#### 8. Exit codes

| Code | Meaning | Commands |
|---|---|---|
| `0` | Success, no threshold triggered | all |
| `2` | Usage/input error | all |
| `3` | Invalid/unverified bundle | `verify`, `sources`, `analyze` |
| `4` | Internal analysis, catalog, collector, or report error | `verify`, `sources`, `analyze`, `catalog`, `collect` |
| `10` | Findings at/above `--fail-on` | `analyze` only |

`explain` uses `2` for an invalid report or unknown instance ID.

---

#### 9. Global behavior

##### Color

- ANSI color only when stdout is a TTY, `NO_COLOR` is unset, and `--no-color`
  is absent.
- Color is never the only state indicator; labels (`critical`, `trusted`) are
  always printed.
- Strip ANSI/control characters from all bundle-derived strings before printing.

##### Errors

- Usage errors: `error: <message>` plus `Try 'lacuna <command> --help'.`
- Bundle errors: one line plus a table of issues (max 20; more are summarized).
- Internal errors: `error: analysis failed: <message>`; `--debug` adds a
  traceback. Never print a traceback for expected bundle/parse failures.
- Do not print the analyst's absolute bundle/output paths in reports; console
  may print the path the user gave. Host-internal evidence paths may appear in
  evidence and must be escaped.

##### JSON

- JSON output is UTF-8, `ensure_ascii=False`, sorted keys, indent 2, trailing
  newline.
- Timestamps use `YYYY-MM-DDTHH:MM:SSZ` in reports and JSON console output.
- No NaN/Infinity. No analyst/bundle absolute paths in report JSON;
  host-internal evidence paths are allowed and escaped.

##### Files

- Create the output directory with `mkdir(parents=True, exist_ok=True)`.
- Write each report to `name.tmp.<pid>` and `os.replace` to the final name.
- Refuse `out_dir` inside `bundle_root` (exit `2`).
- Do not follow symlinks when writing; if the target exists and is not a regular
  file, refuse.
- Do not delete unrelated files.

##### Determinism

- With the same bundle, catalog, options, and `--now`, the bytes of all three
  reports are identical.
- The `Wrote:` line lists formats in the requested order.
- No locale-dependent sorting or number formatting.

---

#### 10. Help text requirements

`lacuna --help` lists the commands with one-line descriptions. Each subcommand
help includes:

- the synopsis,
- what it reads/writes,
- exit codes,
- one example,
- a pointer to `handbook.md#cli-and-report-ux` for details.

Example for `analyze`:

```text
usage: lacuna analyze [-h] -o DIR [--format FORMATS] [--now ISO8601]
                      [--fail-on LEVEL] [--allow-unverified] [--catalog PATH]
                      [--max-events N] [--max-source-mb N] BUNDLE

Analyze a bundle and write report.json, report.md, report.html.
Exit 0 on success; 3 if the bundle is invalid/unverified; 4 on internal error;
10 if --fail-on is triggered.

Example:
  lacuna analyze case-042 -o out --now 2026-11-30T12:00:00Z --fail-on high
```

---

#### 11. UX acceptance tests

A3 must test:

1. `verify` clean/fail/hash-mismatch, text and JSON.
2. `analyze` all formats, default and explicit; output inside bundle refused.
3. `--format` invalid/duplicate/empty.
4. `--now` naive/invalid; determinism of bytes across two runs.
5. `--fail-on` boundaries (`none`, `high` with a high finding, `critical` with a
   medium finding).
6. `--allow-unverified` emits `LAC-EV-014` and continues; without it exits 3.
7. `sources` text/JSON and reasons.
8. `explain` known/unknown ID, invalid report.
9. `catalog` text/JSON and custom catalog error.
10. `collect` non-Windows error and dry-run (Windows smoke).
11. HTML has no `<script>`, no external asset references, CSP meta, and escapes
    a `<script>` string in evidence.
12. Console output contains no ANSI when `NO_COLOR=1`/`--no-color`.
13. Exit codes match §8 for every path.

</details>

<a id="testing"></a>
<details>
<summary>Test strategy and fixture contract</summary>

### 07 — Test Strategy and Fixture Contract

**Status:** frozen for v0.1. Tests prove behavior; the report proves the tests
ran.

---

#### 1. Philosophy

1. **Behavior, not implementation.** Test the observable contract: parsed events,
   facts, findings, report bytes, exit codes.
2. **Every finding has a positive and a negative test.** The negative test is as
   important as the positive one: a clean or indeterminate fixture must not
   produce the finding.
3. **Synthetic only.** No real hostname, username, SID, path, hash of private
   data, or log excerpt is committed. Use `WS-01`, `analyst`, `S-1-5-21-...-1001`,
   and `C:\Users\analyst`.
4. **Deterministic.** Fixed timestamps, fixed `--now`, sorted output. No sleeps,
   no network, no wall-clock assertions.
5. **Fast by default.** Unit and integration tests run in seconds. Performance
   and Windows collector tests are marked and run in the gate.
6. **Failure is a feature.** Malformed inputs must produce warnings/findings, not
   tracebacks. Test them.
7. **No tautologies.** Do not test that a constant equals itself, that a mock was
   called, or that a function returns a value it was given. Test a consumer-
   visible consequence.

---

#### 2. Layers

| Layer | Location | Scope | Speed |
|---|---|---|---|
| Unit | `project/tests/unit/**` | Parsers, facts, analyzers, report renderers, model, security helpers | ms |
| Integration | `project/tests/integration/cli/**` | CLI commands, exit codes, files, JSON/HTML output | seconds |
| Golden | `project/tests/integration/golden/**` | Byte-identical reports for fixed bundles + `--now` | seconds |
| Security | `project/tests/security/**` | Hostile inputs, injection, resource limits | seconds |
| Performance | `project/tests/perf/**` | 100k-event bundle, time and memory | tens of seconds, marked `slow` |
| Collector | `project/tests/collector/**` | PowerShell dry-run/smoke, manifest validation | seconds, Windows only |

Test markers: `windows`, `slow`, `security`, `perf`. `pytest -q` runs
everything; use `-m 'not slow'` for a fast iteration loop. The gate runs
`slow`/`perf` explicitly as well. `windows` tests skip on non-Windows.

---

#### 3. Fixture builders (frozen API)

A0 implements `project/tests/fixtures/builders.py`. A1/A2/A3 use it; they do not edit it.
If a method is missing, add a local helper in your own test module or report a
blocker. Do not fork the builder.

##### 3.1 Types

```python
@dataclass(frozen=True)
class EventSpec:
    timestamp: datetime  # timezone-aware UTC
    event_code: int | None
    channel: str
    provider: str = "Microsoft-Windows-Test"
    record_id: int | None = None
    user: str | None = None
    fields: Mapping[str, str] = field(default_factory=dict)
    computer: str = "WS-01"


@dataclass(frozen=True)
class AuditRow:
    subcategory: str
    guid: str
    inclusion: str
    exclusion: str = ""
    target: str = "SYSTEM"


@dataclass(frozen=True)
class ChannelSpec:
    log_name: str
    is_enabled: bool = True
    max_size_bytes: int = 67_108_864
    record_count: int = 1000
    last_write_utc: datetime | None = None
    log_mode: str = "Circular"


@dataclass(frozen=True)
class FileSpec:
    name: str
    size: int = 1234
    modified_utc: datetime | None = None
    created_utc: datetime | None = None
    accessed_utc: datetime | None = None
```

##### 3.2 `BundleBuilder`

```python
class BundleBuilder:
    def __init__(
        self,
        root: Path,
        *,
        bundle_id: str = "test-bundle",
        created_utc: datetime = ...,
        window: tuple[datetime, datetime] | None = (..., ...),
        host: Mapping[str, Any] | None = None,
    ) -> None: ...

    def add_evtx(
        self,
        source_id: str,
        channel: str,
        events: Iterable[EventSpec],
        *,
        collected_utc: datetime | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None: ...

    def add_auditpol(
        self,
        rows: Iterable[AuditRow],
        *,
        source_id: str = "auditpol",
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_channels(
        self,
        channels: Iterable[ChannelSpec],
        *,
        source_id: str = "channels",
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_host(
        self,
        *,
        source_id: str = "host",
        elevated: bool = True,
        host: Mapping[str, Any] | None = None,
        services: Iterable[Mapping[str, str]] = (),
        defender: Mapping[str, Any] | None = None,
        powershell: Mapping[str, Any] | None = None,
        artifacts: Mapping[str, Any] | None = None,
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_file_listing(
        self,
        source_id: str,
        artifact: str,
        files: Iterable[FileSpec],
        *,
        root: str = "C:\\Windows\\Prefetch",
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_reg_text(
        self,
        source_id: str,
        text: str,
        *,
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_jsonl(
        self,
        source_id: str,
        events: Iterable[EventSpec],
        *,
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_raw_source(
        self,
        source_id: str,
        kind: str,
        relative_path: str,
        content: bytes,
        *,
        channel: str | None = None,
        collected_utc: datetime | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None: ...

    def add_missing(
        self,
        *,
        source_id: str | None = None,
        kind: str | None = None,
        channel: str | None = None,
        reason: str = "collection_error",
        detail: str = "",
    ) -> None: ...

    def tamper(
        self,
        source_id: str,
        *,
        mode: str = "byte",  # byte | hash | size | path | missing
    ) -> None: ...

    def write(self, *, manifest_overrides: Mapping[str, Any] | None = None) -> Path: ...
```

`write()` writes the manifest last and returns the bundle root. It hashes every
source. `tamper()` mutates the source file or manifest after `write()` for
integrity tests (call it after writing).

##### 3.3 Convenience

```python
def make_event(
    when: datetime,
    code: int,
    channel: str,
    *,
    record_id: int | None = None,
    user: str = "analyst",
    fields: Mapping[str, str] | None = None,
) -> EventSpec: ...


def make_clean_bundle(root: Path) -> Path: ...
```

`make_clean_bundle` builds the full 24-hour baseline in §4 in a temporary
directory. The committed `project/tests/fixtures/bundles/clean_minimal/` is a smaller
**valid** bundle used for `verify` and CLI smoke tests; it is not required to
produce zero findings, because A0 does not implement parsers. Golden/analysis
tests use `make_clean_bundle`.

##### 3.4 Determinism rules

- Default timestamps: `2026-11-23T00:00:00Z` through `2026-11-30T00:00:00Z`.
- Default `created_utc`: `2026-11-30T12:00:00Z`.
- Default `--now`: `2026-11-30T12:00:00Z`.
- Default host: `WS-01`, Windows 11, build `22631.4460`, timezone `UTC`.
- Sequence numbers/record IDs are assigned deterministically if omitted.
- XML/JSON serialization is stable (sorted fields where order is not semantic).

---

#### 4. Baseline fixture: generated by `make_clean_bundle`

Purpose: prove that a well-formed, consistent bundle produces **zero**
`high`/`critical` findings. This is a builder-generated scenario; the committed
`clean_minimal` directory is only the verify/CLI smoke fixture described in
§3.3.

Setup:

- Window: `2026-11-29T00:00:00Z` .. `2026-11-30T00:00:00Z` (24 h).
- Security: 4624, 4634, 4688 (10 events), 4719 that **adds** auditing (not
  weakening), no 1102.
- System: 7036 normal service events, 6005/6006 pair at boot (before window),
  no 104.
- Sysmon: 1 events matching the 4688 events, 11/12/13 events.
- Microsoft-Windows-PowerShell/Operational: 4104 matching powershell.exe runs.
- Auditpol: Process Creation `Success and Failure`, Logon `Success`.
- Channels: Security/System/Sysmon/PowerShell enabled, 64 MiB, last write within
  window.
- Host: elevated, Sysmon running, WinPS script block logging true, Core false.
- Prefetch: 10 files matching executions, modified in window.
- `collection.missing`: none.

Expected:

- `findings` contains no `high`/`critical`.
- `LAC-EV-012` must not fire (channels ≥ 64 MiB).
- `LAC-EV-004` must not fire (continuous events, no 6 h gap).
- `LAC-EV-005` must not fire (full span).
- Coverage: `process_execution`, `powershell_execution`, `logon_activity`,
  `log_integrity` all `observed`.
- Exit 0 with default `--fail-on none`.

Any low/info findings must be intentional and documented in the fixture test.

---

#### 5. Scenario matrix

Each scenario is built in `tmp_path`; no committed binary evidence. Expected
findings are exact sets unless marked "optional".

| # | Fixture | Injection | Expected findings | Must not fire |
|---|---|---|---|---|
| 1 | `clean_minimal` | none | none high/critical | 001, 002, 004, 005, 007, 008, 009, 010, 011, 013, 014 |
| 2 | `clear_security` | Security 1102 at 02:11, events before/after | 001 critical; Security suppressed | 005 for Security; 007 |
| 3 | `clear_system` | System 104 naming System | 001 critical; System suppressed | 005 for System |
| 4 | `audit_weakened` | 4719 Process Creation removes Success; Sysmon 1 present; no 4688 after | 002 high; 007 high (optional if zero 4688) | 010 |
| 5 | `audit_readiness` | audit disabled, Sysmon absent, Prefetch executions | 002 high | 007 (audit not enabled) |
| 6 | `service_stop` | 1100 + 6 h gap + witness activity | 003 high; 004 suppressed/explained | 004, 005 for Security |
| 7 | `gap_security` | 6 h hole, witness activity, no suppression | 004 medium | 001, 005 |
| 8 | `retention_start` | Security starts 12 h after System activity | 005 high/medium | 004 (gap before first is not 004) |
| 9 | `end_gap` | Security stops 12 h before System activity | 005 high/medium | 004 (gap after last is not 004) |
| 10 | `future_timestamps` | 5 Security events at collected+2 h | 006 medium | 004 unless gap qualifies |
| 11 | `missing_4688` | audit enabled, Sysmon 1 events, 4688=0 | 007 high | 010 (no 4688 to compare) |
| 12 | `missing_4104` | WinPS logging true, powershell.exe runs, 4104=0 | 008 medium | 007 |
| 13 | `missing_4104_core` | Core logging true, pwsh runs, Core 4104=0 | 008 medium | 008 winps |
| 14 | `sysmon_stopped` | Sysmon 4 stop + service stopped | 009 high; Sysmon suppressed | 007 |
| 15 | `sysmon_filtered` | Sysmon runs, 4688 events, other Sysmon events, no event 1 | 009 medium/low | 007 |
| 16 | `exec_disagreement` | 10 Sysmon 1, 1 matching 4688, audit enabled, 3+ unmatched | 010 medium | 007 |
| 17 | `missing_security` | no evtx-security; `collection.missing` access_denied | 011 high | 007 (source unavailable) |
| 18 | `missing_config` | no host/audit/channels sources | 011 medium; expectations indeterminate | 002 (unknown) |
| 19 | `channel_disabled` | channels Security disabled; Security XML present with events | 012 medium | 001 |
| 20 | `channel_small` | Security max size 10 MiB | 012 low | 001 |
| 21 | `parse_failure` | malformed XML in Security; other sources valid | 013 high; Security unavailable | 007 (source unavailable) |
| 22 | `partial_parse` | 1 bad event timestamp among 100 | 013 medium; source degraded | 001 |
| 23 | `hash_mismatch` | tamper byte; analyze without flag | exit 3, no report | all |
| 24 | `hash_mismatch_allowed` | same + `--allow-unverified` | 014 critical; source unavailable | findings from that source |
| 25 | `path_escape` | manifest path `../outside` | exit 3 | all |
| 26 | `duplicate_ids` | two sources with same id | exit 3 | all |
| 27 | `unknown_kind` | kind `evtx_binary` | exit 3 | all |
| 28 | `inferred_window` | no manifest window | info warning; 005/011 not fired | 005, 011 |
| 29 | `idle_empty` | sources present, zero events, no witness activity | no high findings | 004 |
| 30 | `prefetch_only` | Prefetch files, no 4688/Sysmon, audit disabled | 002 high | 007 |

Notes:

- Scenario 2: 001 suppresses 005 for Security. 007 must be `indeterminate`
  because Security is suppressed.
- Scenario 4: if 4688 existed before the change, 007 may fire with zero 4688
  after; the expectation uses window counts. Document the exact setup in the
  test. Prefer a window where 4688=0 to make 007 deterministic.
- Scenario 6: 003's severity is high when a gap follows; 004 may also fire
  unless the test marks 003 as explaining the gap. Engine rule: 004 is skipped
  when a suppression event is at an edge. Test that.
- Scenario 15: `EXP-SYSMON-1` requires other Sysmon events; ensure 11/12 exist.
- Scenario 17: no Security source and no 4688; 011 high. 007 indeterminate.
- Scenario 21: malformed XML → 013; no 007 because Security unavailable.
- Scenario 28: no manifest window → coverage/collection expectations
  indeterminate, but direct findings still run. No 005/011.
- Scenario 29: zero events with no host activity → `trusted` + `no_events_in_window`,
  no 004.
- Scenario 30: Prefetch proves executions; audit disabled, Sysmon absent → 002.
- Scenario 31: aggregate cap retains earliest events deterministically; each
  affected source is degraded with LAC-EV-015, cap-dependent expectations are
  indeterminate, and capped streams do not produce gap findings.

---

#### 6. Unit test requirements

##### 6.1 Model and bundle

- Manifest parse: valid, missing fields, wrong types, unknown schema, duplicate
  JSON keys, NaN, oversized.
- Path validation: `..`, absolute, backslash, drive letter, ADS, reserved name,
  trailing dot/space, symlink, case-insensitive collision.
- Hash/size verification: pass, mismatch, missing file, `allow_unverified`.
- Deterministic manifest hash.
- `FactStore`: priority, conflicts, missing facts, `require` raises.

##### 6.2 Ingest

For each of the 7 kinds:

- Happy path: expected event/artifact/fact counts and values.
- Empty file: zero events, source present, warning.
- Malformed record: skip + warning, other records retained.
- Encoding: BOM, UTF-16LE, invalid bytes.
- Limits: event cap, field cap, line cap.
- Aggregate caps: below, exact, overflow across sources, zero capacity,
  malformed-source interaction, deterministic selected records and reports,
  retained per-source statistics/facts, LAC-EV-015, and indeterminate
  absence-based expectations.
- Timestamps: fractional 7 digits, `Z`/offset, naive (reject), invalid.
- XML: DTD/entity (reject), deep nesting (reject), missing EventID (keep),
  missing time (skip), UserData flattening.
- CSV: header/no header, quoted commas, localized header, bad row, GUID
  normalization.
- JSON: duplicate keys, NaN, wrong types, null fields.
- REG: UTF-16LE, dword/qword, whitelisted/ignored keys, continuation.
- JSONL: blank lines, bad line, missing fields, unknown keys.

##### 6.3 Analyze

- Facts: source stats, suppression, activity counts, window explicit/inferred.
- Gap algorithm: boundaries, <10 events, median factor, witness requirement,
  suppression skip, cap.
- Retention/end: exactly at slack, outside slack, suppressed skip.
- Audit: 4719 add vs remove, GUID known/unknown, current-state readiness.
- Clear: 1102, 104 with known/unknown channel, subject fields.
- Service: 1100, 6006/6005, 7036 EventLog, normal shutdown alternative.
- Clock: 300 s boundary, >1 h severity, per-source aggregation.
- Corroboration: match/no-match, tolerance boundary, user matching, 3-event
  threshold, audit precondition.
- Sysmon: service stop, config change, filtered event 1, other events.
- Expectations: all three kinds, each status, missing fact, suppressed source,
  custom catalog.
- Collector: exact/overflow/empty/failed channel queries, per-channel metadata,
  max-events lookahead, and PowerShell 5.1 execution of the production query
  helper using mocked events. Do not query host telemetry in tests.
- Dedupe: same key merges evidence, caps, ordering.
- Instance ID stability across input order.

##### 6.4 Report

- JSON: schema, required fields, sorted keys, no NaN, no analyst/bundle
  absolute paths (host evidence paths allowed), all findings have evidence.
- Markdown: section order, escaping, no raw HTML, table integrity.
- HTML: CSP, no `<script>`, no external assets, escaping `<script>` in every
  dynamic field, `lang`, table captions, print CSS present.
- Console: no ANSI with `--no-color`, sanitization, no findings message.
- Atomic writes; refuse output inside bundle.

---

#### 7. Golden tests

- Build the baseline with `make_clean_bundle(tmp_path)`; use the committed
  `project/tests/fixtures/bundles/clear_security/` for the clear scenario.
- Run `analyze --now 2026-11-30T12:00:00Z --format json,md,html`.
- Compare each file byte-for-byte with `project/tests/integration/golden/<scenario>/`.
- Include a second run and compare run1 vs run2.
- Golden files are generated by the agent once and reviewed by the supervisor;
  they are not regenerated automatically on failure (that would hide regressions).
- If a legitimate output change is approved, update the golden files in the same
  commit with a note in the report.

Golden files must not contain the analyst's/bundle's absolute paths, the agent's
username, or the current date; host-internal evidence paths are allowed.

---

#### 8. Security tests

Required (see `handbook.md#security`):

1. **XXE / external entity**: XML with `<!DOCTYPE ... SYSTEM "file:///...">` →
   reject, no file read, `LAC-EV-013`.
2. **Billion laughs / entity expansion**: reject within limits, no hang.
3. **Deep XML nesting**: reject, no recursion error.
4. **Path traversal**: `../`, absolute, drive-relative, encoded traversal,
   symlink, junction/reparse; all exit 3.
5. **Case collision**: `A.xml`/`a.xml` in manifest → exit 3 on Windows.
6. **Oversized manifest/source/field/line**: bounded error/finding.
7. **Malformed JSON/CSV/REG/JSONL/YAML**: warning + finding, no traceback.
8. **YAML alias bomb**: safe_load + size/schema limits, no expansion.
9. **HTML injection**: hostname/user/fields containing `<script>`,
   `</td><td>`, quotes, Unicode bidi controls; assert escaped and no script.
10. **ANSI injection**: `\x1b[2J` in evidence; assert stripped in console/HTML.
11. **CSV formula injection**: strings beginning `=`, `+`, `-`, `@` must be
    escaped in reports (no CSV output, but Markdown/HTML must not execute).
12. **Report path**: output inside bundle refused; symlink target refused.
13. **Unlisted file**: ignored with warning, never parsed.
14. **Hash mismatch**: fail closed unless allowed; 014 emitted.
15. **No network**: monkeypatch `socket.socket` to raise; run analyze on a
    synthetic bundle; assert no call.
16. **No shell execution**: monkeypatch `subprocess.run`/`os.system` to raise;
    run analyze; assert no call.
17. **Zip unsupported**: a `.zip` path → exit 3 with a clear message.
18. **Duplicate JSON keys**: manifest with duplicate `sources` keys → exit 3.

Security tests must assert both the error/finding and the absence of side
effects (no file read outside root, no network, no child process).

---

#### 9. Performance test

`project/tests/perf/test_100k_events.py` (marker `slow`):

- Generate 100k events across Security, System, Sysmon, PowerShell, with
  realistic field counts and 10k Prefetch files.
- Analyze with fixed `--now`.
- Assert wall time < 10 s on the development machine (record actual; fail only
  if > 10 s by a margin? Use a hard 20 s safety bound and report actual; the
  goal is 10 s).
- Measure Python peak with `tracemalloc`; assert < 1 GiB. On Windows, use
  `tracemalloc` only; do not add `psutil`.
- Assert the output is deterministic and all findings have evidence.
- Do not commit the generated bundle; build in `tmp_path`.

If the machine is slower, record the actual and do not silently raise the bound;
the supervisor decides. The test's purpose is to catch algorithmic regressions,
not benchmark hardware.

---

#### 10. Collector tests

`project/tests/collector/`:

- **Dry-run** (Windows): `lacuna collect ... --dry-run` prints a plan, creates no
  files, exits 0.
- **Smoke** (Windows, no admin required): call the PowerShell script directly
  with `-Channels Application -MaxEventsPerChannel 20 -OutputDir <tmp>`; assert
  `manifest.json`, `sources/evtx-application.xml`, `channels.json`, `host.json`
  exist; `lacuna verify` exits 0.
- **Refuse overwrite**: existing `manifest.json` → collector exits non-zero and
  leaves the existing files untouched.
- **No destructive commands**: static assertion that the script contains no
  `wevtutil cl`, `Clear-EventLog`, `Remove-EventLog`, `Set-Service`,
  `Stop-Service`, `Restart-Service`, `Remove-Item` on host paths, registry
  writes, or `Invoke-Expression` on collected content. This is a guardrail, not
  a proof; A7 reviews the script.
- **Path containment**: output dir with `..`/absolute path handled by PowerShell
  resolution; writes only under the resolved output.
- **Manifest hashes**: independently hash every source and compare.
- **Partial channel**: request a nonexistent channel; manifest records
  `channel_not_found`; exit 0 if manifest written.

Non-Windows: skip with a clear reason. Do not require elevation; Security channel
tests are manual.

---

#### 11. Determinism checks

- Two `analyze` runs with the same `--now` produce byte-identical JSON/MD/HTML.
- Shuffling source insertion order produces identical findings/instance IDs
  (ingest sorts).
- Shuffling event order produces identical output (events sorted).
- A report generated on Windows and Linux with the same bundle/`--now` is
  byte-identical (no path separators, locale, or line-ending differences).
- `report.json` uses `\n`; HTML/Markdown use `\n`.
- No timestamps other than `generated_utc` and evidence timestamps.

---

#### 12. CI and commands

```bash
uv sync --dev
uv run ruff check .
uv run mypy src
uv run pytest -q
uv run pytest -q -m slow          # perf (and any slow tests)
uv run pytest -q -m windows       # Windows-only
uv run pytest --cov=lacuna --cov-report=term-missing
```

CI matrix: Ubuntu + Windows, Python 3.11 and 3.13.

**Platform note:** commands in this repository use `/tmp` in examples. On
PowerShell/Windows use `$env:TEMP` and the venv `Scripts/` directory. `uv run`
works identically. Tests must use `tmp_path`, never a hard-coded `/tmp`.

Coverage target: ≥ 85% for `model`, `ingest`, `analyze`; ≥ 80% for `report`.
Coverage is a floor, not a goal; do not add assertion-free tests to raise it.

---

#### 13. Gate matrix

| Gate | Required tests | Command |
|---|---|---|
| G0 | Model, bundle verify, builders, CLI version | `pytest project/tests/unit/model project/tests/integration/cli/test_version.py -q` |
| G1 | All ingest + analyze scenarios | `pytest project/tests/unit/ingest project/tests/unit/analyze -q` |
| G2 | Report + CLI | `pytest project/tests/unit/report project/tests/integration/cli -q` |
| G3 | Security + perf + golden + full | `pytest -q && pytest -q -m slow` |
| G4 | Fresh install + README commands | manual commands in `roadmap.md#execution-and-evidence-rules` |
| G5 | Full final | `pytest -q && ruff check . && mypy src` |

---

#### 14. Test data rules

- Synthetic hosts: `WS-01`, `WS-02`, `DC-01`.
- Synthetic users: `analyst`, `administrator`, `SYSTEM`, `LOCAL SERVICE`.
- Synthetic SIDs: `S-1-5-21-1000000000-1000000000-1000000000-1001`.
- Synthetic paths: `C:\Users\analyst\...`, `C:\Windows\...`.
- No real IPs; use documentation ranges `192.0.2.0/24`, `2001:db8::/32`.
- No real hashes of private files; use deterministic fake hex.
- No malware; no executable content.
- Fixtures are text; commit XML/JSON/CSV/REG/JSONL only.
- Generated bundles go under `tmp_path` or a gitignored `build/` directory.

---

#### 15. Definition of done for tests

- New behavior has a test that fails if the behavior regresses.
- Every finding ID appears in at least one positive scenario and one negative
  scenario.
- Malformed input tests assert no traceback and a finding/warning.
- Security tests assert no side effects.
- Golden tests are byte-stable.
- The test command was run after the last edit; its output is in the report.
- Slow tests are marked and documented; they do not run on every edit.
- No test depends on network, elevation, real evidence, time of day, locale, or
  filesystem ordering.

</details>

<a id="security"></a>
<details>
<summary>Security threat model and hardening</summary>

### 08 — Security Threat Model and Hardening

**Status:** v0.1 security controls remain in force; Phase 1 clarifies bounded
event retention and explicit collector truncation state.

This document is about the security of **Lacuna itself**. It is not a claim that
Lacuna makes a host secure.

---

#### 1. Assets

| Asset | Why it matters |
|---|---|
| Evidence integrity | A report is only useful if it describes the bytes the analyst intended to analyze. |
| Analyst workstation | The analyzer runs on a trusted machine but parses hostile input. |
| Collector host | The collector runs elevated and must not modify the host or leak data. |
| Report content | Reports contain hostnames, usernames, paths, SIDs, and event excerpts. They are sensitive. |
| Tool supply chain | A compromised dependency or template could forge findings. |
| Audit trail | Hashes, manifest hash, catalog hash, and deterministic output let another analyst reproduce the assessment. |

Non-assets for v0.1: multi-tenant isolation, network service availability,
real-time detection, legal admissibility.

---

#### 2. Trust boundaries

```mermaid
flowchart LR
    A[Authorized analyst] -->|runs| C[Collector on host]
    C -->|writes| B[Untrusted bundle]
    B -->|parsed by| L[Analyzer on analyst workstation]
    L -->|writes| R[Reports]
    H[Hostile bundle author] -.->|crafts| B
    S[Supply chain] -.->|deps/templates| L
```

1. **Bundle → analyzer**: fully untrusted. May be malicious, malformed,
   inconsistent, oversized, or crafted to exploit parsers.
2. **Collector → host**: privileged and read-only. A bug can modify the host or
   write outside the output directory.
3. **Analyzer → report**: report content is attacker-influenced (event fields,
   hostnames, usernames). It must be escaped and sanitized.
4. **Host → collector**: a compromised host can lie consistently. Hash
   verification proves integrity since collection, not truthfulness.
5. **Dependency → tool**: a malicious dependency can do anything. Minimize,
   pin, and review.

---

#### 3. Threat model

| # | Threat | Vector | Impact | Likelihood | Mitigation | Test |
|---|---|---|---|---|---|---|
| T1 | XML external entity / file read | `evtx_xml` DOCTYPE/entity | Local file disclosure, SSRF-like behavior | Medium | `defusedxml` only; reject DTD/entities; no network; size/depth limits | XXE, entity expansion, external file canary |
| T2 | XML entity expansion / DoS | Billion laughs, deep nesting | Hang/OOM | Medium | Entity rejection, depth 128, event/size caps | Bomb fixtures, timeout |
| T3 | Path traversal | Manifest `../`, absolute, symlink | Read/write outside bundle | High | `safe_join`, lexical + resolved containment, symlink/reparse rejection, casefold collision | Traversal suite |
| T4 | Hash mismatch accepted silently | Tampered source | False trust | Medium | Fail closed; `--allow-unverified` explicit + `LAC-EV-014` | Tamper tests |
| T5 | Parser crash on malformed input | Bad CSV/JSON/REG/XML | Denial of analysis | High | Per-source exception boundary; warnings + `LAC-EV-013`; limits | Malformed corpus |
| T6 | Resource exhaustion | Huge manifest/source/field/line | OOM/CPU | Medium | Size/event/field/line limits; streaming XML; caps | Limit tests |
| T19 | Event truncation mistaken for complete evidence | Per-source/aggregate event bound | False absence assessments | Medium | Earliest-event bounded retention; source warning + LAC-EV-015; cap-dependent expectations become indeterminate | Exact/overflow/multi-source/report tests |
| T7 | HTML injection | Hostname/user/field contains `<script>` | Code execution when report opened | Medium | Jinja2 autoescape; CSP; no JS; escape every dynamic value; sanitize controls | Injection suite |
| T8 | ANSI/terminal injection | Field contains escape sequences | Terminal manipulation, spoofed output | Low/Medium | Strip control/ANSI; truncate; labels | Console tests |
| T9 | Report path escape/overwrite | `-o` inside bundle, symlink target | Evidence modification | Medium | Refuse output inside bundle; safe writes; `os.replace`; no symlink follow | CLI tests |
| T10 | Collector modifies host | Bug/malicious flag | Evidence destruction, system change | Low (but severe) | Read-only script; no clear/service/registry writes; fixed commands; review | Static + code review |
| T11 | Collector writes outside output | Path traversal/relative paths | Overwrite files | Low | Resolve output; create only under it; refuse existing manifest; `-LiteralPath` | Smoke/containment tests |
| T12 | Collector command injection | Channel name/user args | Arbitrary PowerShell | Medium | Pass as array/validated parameters; no `Invoke-Expression`; fixed command shapes | Review + fuzz args |
| T13 | Report leaks PII/secrets | Evidence excerpts, usernames, paths | Privacy breach | Medium | Minimize excerpts; no messages/script blocks; document sensitivity; future redaction | Review, grep reports |
| T14 | Supply-chain compromise | Dependency/template | Forged output/code execution | Low/Medium | 3 runtime deps; lockfile; CI; no postinstall; review diffs | `uv.lock`, `pip-audit` |
| T15 | Forged bundle (consistent hashes) | Attacker rewrites manifest + sources | False evidence | Medium | Hash is integrity only; no signature v0.1; document; future signing | Docs + review |
| T16 | Malicious catalog | `--catalog` points to hostile YAML | Code execution/DoS | Low | `yaml.safe_load`, size limit, schema validation, no constructors, exit 4 | YAML bomb/unknown keys |
| T17 | Report forgery after analysis | Local attacker edits report | Misleading reviewer | Medium | Deterministic report + instance IDs; reviewer re-runs; future signature | Docs |
| T18 | Zip slip | Future zip bundles | Path escape | Not v0.1 | Zip unsupported; reject `.zip`/`.lacuna.zip` | CLI test |

Likelihood/impact are qualitative; the table is a prioritization tool, not a
quantitative risk assessment.

---

#### 4. Controls by component

##### 4.1 Manifest and paths

- `security/paths.py`:
  - `validate_source_path(rel: str) -> PurePosixPath` rejects absolute paths,
    `..`, `.`, backslash, drive letters, NUL/control characters, trailing
    dot/space, reserved names, and empty components.
  - `safe_join(root: Path, rel: PurePosixPath, limits: Limits) -> Path` resolves
    and verifies containment; rejects symlinks/reparse points on the source and
    every parent.
  - Casefold collision detection across manifest paths.
  - No file reads before validation.
- Source IDs: regex, uniqueness, length.
- Duplicate JSON keys: reject via `object_pairs_hook`.
- NaN/Infinity: reject via `parse_constant`.
- Manifest size: 1 MiB before parse.
- Extra files: ignored, warning only; never parsed.

##### 4.2 XML

- `defusedxml.ElementTree` only. No `xml.etree` fallback.
- Reject DTD, entities, XInclude, external references.
- `iterparse` with element clearing.
- Depth limit 128, file size limit, event cap, field cap.
- Aggregate event retention is bounded and deterministic. Sources that lose
  valid events receive a warning and LAC-EV-015; absence-based rules do not
  interpret a capped stream as complete.
- No XSLT, no schema fetching, no network.
- Malformed XML: source unavailable + `LAC-EV-013`; other sources continue.

##### 4.3 JSON / JSONL

- File size cap before read.
- `json.loads` with `parse_constant` rejecting NaN/Infinity; duplicate key
  rejection for manifest (and for source JSON where feasible).
- Catch `RecursionError`, `UnicodeDecodeError`, `json.JSONDecodeError`.
- JSONL: line cap, line count cap, skip bad lines with warnings.
- No `pickle`, no `eval`, no dynamic object construction.

##### 4.4 CSV

- `csv.reader` with field size limit (`csv.field_size_limit`).
- Row cap; line cap.
- No formula evaluation. If a value begins `=`, `+`, `-`, `@`, it is treated as
  text and escaped in reports.
- Header detection is positional; no locale-dependent assumptions.
- Invalid rows: skip + warning.

##### 4.5 REG text

- Decode UTF-16LE/UTF-8 with explicit errors; no replacement.
- Line length and continuation caps.
- Whitelist of key prefixes; ignore others.
- Parse only `dword:`, `qword:`, quoted strings, and `hex:` for known values.
- No registry API calls, no hive parsing, no `reg import`.

##### 4.6 YAML catalog

- `yaml.safe_load` only.
- File size cap 512 KiB; alias/anchor expansion bounded by schema depth and
  file size.
- Validate schema, required fields, operators, IDs, and finding references.
- Unknown keys → error (catalog is tool config, unlike bundle inputs).
- No arbitrary tags/constructors.
- Malformed catalog → exit 4, no partial analysis.

##### 4.7 Reports

- HTML: Jinja2 with `autoescape=True` for `.html.j2`; every dynamic value goes
  through the template. No `|safe`.
- CSP meta: `default-src 'none'; style-src 'unsafe-inline'; img-src data:;
  base-uri 'none'; form-action 'none'`.
- No `<script>`, `<iframe>`, `<object>`, `<embed>`, external fonts/images/CSS.
- Documentation links are plain `<a href="https://...">` with
  `rel="noopener noreferrer"`; they do not load resources.
- Sanitize control characters/ANSI and truncate excerpts to 300 chars.
- Markdown: escape pipes, backticks, `<`, and control characters; no raw HTML.
- JSON: no analyst/bundle absolute paths, no environment variables, no
  unbounded raw data. Host-internal evidence paths are case data and must be
  escaped/capped, not silently removed.
- Console: strip ANSI/control; truncate; never print raw XML.

##### 4.8 CLI and process execution

- `argparse`; no shell interpolation.
- `collect` invokes PowerShell with an argument list; no `shell=True`, no string
  concatenation of user data.
- Channel names validated by the collector; reject control characters and
  newlines before passing.
- `--catalog`, `-o`, and bundle paths resolved/validated.
- `--debug` prints tracebacks only for internal errors; bundle/parse failures
  print concise messages.
- No network calls; no telemetry; no update check.
- No `eval`, `exec`, `pickle`, `__import__` on bundle data.

##### 4.9 Collector

Hard rules:

- Read-only: no `Clear-EventLog`, `Remove-EventLog`, `wevtutil cl`, `Set-Service`,
  `Stop-Service`, `Restart-Service`, registry writes, `Remove-Item` on host
  paths, or file writes outside `-OutputDir`.
- No execution of collected files, command lines, scripts, or URLs.
- No credential access, LSASS access, memory acquisition, or network calls.
- No `Invoke-Expression` on any collected/value data.
- Refuse to overwrite an existing `manifest.json` in the output directory.
- Per-channel collection probes at most one event beyond its configured write
  limit. Explicit `collection_truncated` metadata distinguishes observed
  truncation from a source that failed to collect.
- Create the output directory if absent; resolve it; write only under it.
- Write `manifest.json` last, after hashing every source.
- Record missing channels with a reason; do not silently skip.
- `-DryRun` writes nothing.
- Elevation is checked and recorded; the script continues with a warning if not
  elevated, recording access-denied channels.
- `Get-WinEvent` is used with a bounded time window and `-MaxEvents`; no
  unbounded loops.
- The script has `#requires -Version 5.1` and no PowerShell 7-only syntax.
- `$ErrorActionPreference = "Stop"` for setup, but per-channel errors are caught
  and recorded.

##### 4.10 Supply chain

- Runtime deps fixed: `defusedxml`, `PyYAML`, `Jinja2`.
- `uv.lock` committed; reproducible install.
- CI runs `ruff`, `mypy`, `pytest`, and optionally `pip-audit`.
- No post-install scripts.
- Templates/catalog are package data, included in the wheel and reviewed.
- Build artifacts (`dist/`) are not committed.
- Release notes list dependency changes.

---

#### 5. Privacy and data handling

- Reports contain hostnames, usernames, SIDs, file paths, event codes, and short
  excerpts. Treat them as sensitive case data.
- v0.1 does not redact automatically. Do not include full messages, script
  blocks, command lines beyond the excerpt cap, tokens, or credentials.
- The analyzer makes no network calls and writes no telemetry.
- Do not commit real reports or bundles to the repository.
- For hostile bundles, run the analyzer in a disposable VM or container with no
  network and no access to sensitive mounts. v0.1 is pure Python but parser
  bugs are possible.
- Share the bundle and report only through authorized case channels.

Future (post-v0.1): redaction profiles for users/paths/domains, report signing,
encrypted bundles.

---

#### 6. Residual risks and limitations

1. **Unsigned manifest.** Hash verification detects accidental corruption but
   not a forger who rewrites both manifest and sources. A signed manifest or
   external timestamp is future work.
2. **Host lies.** A compromised host can produce consistent fake events and
   configuration. Lacuna cannot detect a lie that is internally consistent.
3. **Collector privilege.** Running as admin increases the impact of a collector
   bug. The script is deliberately small and read-only, but review is required.
4. **Parser 0-days.** Limits and `defusedxml` reduce risk, not eliminate it. Use
   a disposable environment for hostile bundles.
5. **PII.** Reports can contain sensitive identifiers; no automatic redaction in
   v0.1.
6. **Report forgery.** A local attacker can edit a report; instance IDs help
   detect accidental changes but are not signatures.
7. **No admissibility claim.** Chain of custody, tool validation, and legal
   requirements are the examiner's responsibility.
8. **Heuristic findings.** A false positive is a security/quality risk for the
   analyst; the alternatives and confidence rubric mitigate but do not remove
   it.
9. **Denial of analysis.** A hostile bundle can still consume CPU/disk within the
   configured limits; the CLI should fail cleanly, not hang.
10. **Catalog trust.** A custom catalog is code-like configuration; only use
    catalogs you trust. It is validated but not sandboxed beyond safe YAML.

---

#### 7. Security test plan

A5 implements and A7 reviews:

- XXE, entity expansion, deep nesting, external entity canary.
- Path traversal, absolute path, symlink/junction, case collision, ADS, reserved
  names, encoded traversal.
- Oversized manifest/source/field/line, event cap, recursion.
- Malformed XML/JSON/CSV/REG/JSONL/YAML; no traceback.
- YAML alias bomb, unknown keys, invalid operators, broken finding reference.
- HTML injection in host, user, channel, fields, facts, alternatives,
  recommendations; assert escaped and CSP present.
- ANSI/terminal injection; assert stripped.
- CSV formula strings; assert escaped in Markdown/HTML.
- Output inside bundle refused; symlink output refused.
- Unlisted file ignored, not parsed.
- Hash mismatch fail-closed and `--allow-unverified` path.
- No network: monkeypatch `socket.socket` to raise; analyze a bundle; no call.
- No process execution: monkeypatch `subprocess.run`, `os.system`,
  `os.spawn*` to raise; analyze; no call.
- Collector static checks and smoke containment.
- `pip-audit` (optional, report only).

Tests must assert the absence of side effects, not just the error message.

---

#### 8. Code review checklist (A7)

- Every parser has size/row/field limits and a per-source exception boundary.
- No `xml.etree` import outside `defusedxml`; no `yaml.load`.
- No `eval`/`exec`/`pickle`/`shell=True`/`Invoke-Expression`.
- No path join without `safe_join`; no symlink following.
- No output inside the bundle; atomic writes.
- Every HTML dynamic value is inside an autoescaped template; no `|safe`.
- CSP present; no `<script>`/external assets.
- Evidence excerpts sanitized and capped.
- Console output strips ANSI/control.
- No analyst/bundle absolute paths or environment data in report JSON;
  host-internal evidence paths are allowed.
- Collector contains no destructive command; writes only under output.
- Dependency list unchanged or approved; lockfile consistent.
- Tests cover positive, negative, and malformed paths.
- Report language does not assert compromise/intent.
- Findings all have evidence; no finding from absence without a witness.

---

#### 9. Vulnerability disclosure

- `SECURITY.md` (A6) states: do not open a public issue for a vulnerability;
  contact the maintainer through the repository's private security advisory;
  include a minimal bundle, command, version, and impact; allow 90 days before
  disclosure.
- No bug bounty is implied.
- Fixes get a regression test in `project/tests/security/`.
- A vulnerability in a dependency is handled via `uv.lock` update and release
  notes.

---

#### 10. Security acceptance for v0.1

- No open critical/high issue from A5/A7.
- All security tests pass.
- Hash mismatch fails closed.
- Path traversal/symlink tests cannot read outside the bundle.
- No network or child process during analysis (tested).
- HTML report has no active content or external assets.
- Collector has no destructive command and refuses overwrite.
- Reports contain no absolute local paths.
- Residual risks are documented in `handbook.md#risks`.

---

#### 11. References

- OWASP XML External Entity Prevention Cheat Sheet.
  https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
- OWASP Cross Site Scripting Prevention Cheat Sheet.
  https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- OWASP OS Command Injection Defense Cheat Sheet.
  https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
- `defusedxml` documentation.
  https://github.com/tiran/defusedxml
- Jinja2 autoescape documentation.
  https://jinja.palletsprojects.com/en/stable/api/#autoescaping
- CWE-22 (Path Traversal), CWE-79 (XSS), CWE-611 (XXE), CWE-400 (Resource
  Consumption).
  https://cwe.mitre.org/
- NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident
  Response.
  https://csrc.nist.gov/pubs/sp/800/86/final

</details>

<a id="decisions"></a>
<details>
<summary>Architecture decision records</summary>

### 10 — Architecture Decision Records

Status values: `accepted`, `superseded`, `proposed`.
Each ADR is a decision already made for v0.1 unless marked proposed.

---

#### ADR-001 — Build an evidence-trust analyzer, not another extractor

**Status:** accepted (2026-11-30)

**Context.** Extraction, timelines, and event detection are mature (Plaso,
Timesketch, Velociraptor, KAPE, Hayabusa, Chainsaw). Research on evidence
reliability is emerging (CAFE, DFRWS 2026; timestamp-manipulation studies; SoK
2025). SIEM rules detect individual clear/audit events but do not assess a
bundle's overall trust.

**Decision.** Build Lacuna: source-centric evidence-trust assessment for Windows
DFIR bundles, with a read-only collector, declarative expectations, and
explainable findings.

**Consequences.** The product is complementary to existing tools. It must earn
trust through conservative rules and explicit uncertainty. It cannot claim full
anti-forensics coverage.

**Alternatives rejected.** Agent runtime firewall (crowded, fast-moving); browser
extension auditor (less distinctive); CI/CD scanner (mature incumbents);
detection-coverage compiler (mapping-heavy, crowded); full artifact parser
(maintenance trap).

---

#### ADR-002 — Python 3.11+, stdlib-first, three runtime dependencies

**Status:** accepted

**Context.** The analyzer is I/O- and logic-heavy, not CPU-bound. Agents iterate
faster in Python. A security tool benefits from a small, auditable dependency
surface.

**Decision.** Python `>=3.11`; `uv`; hatchling; `defusedxml`, `PyYAML`, `Jinja2`
only. CLI with `argparse`. No database, async runtime, or plugin loader.

**Consequences.** Slower than Rust/Go for million-event bundles, but within the
v0.1 cap. Three dependencies must be pinned and reviewed. Packaging is simple.

**Alternatives rejected.** Rust/Go (slower agent iteration, no need for native
performance at 100k events); Typer/Click (extra dependency);
Pydantic (runtime cost/complexity for a small schema).

---

#### ADR-003 — Text/native exports only in v0.1

**Status:** accepted

**Context.** Binary EVTX and registry hive parsing requires libraries, fixtures,
and version handling. Test data is hard to synthesize and easy to leak.
Collectors can export XML/CSV/JSON with built-in Windows tools.

**Decision.** v0.1 supports seven text source kinds: EVTX XML, auditpol CSV,
channels JSON, host JSON, file listing JSON, `.reg` text, JSONL. Binary parsing
is post-v0.1.

**Consequences.** The collector is more verbose than an EVTX reader; bundles are
larger. The format is inspectable and testable without binary fixtures. Future
binary parsers plug in as new kinds without analyzer changes.

**Alternatives rejected.** Python `python-evtx`/`regipy` in v0.1 (fixtures,
dependencies, fidelity questions); requiring EvtxECmd (external tool, unclear
licensing/fixtures).

---

#### ADR-004 — Directory bundle + SHA-256 manifest; no zip or signature

**Status:** accepted

**Context.** A bundle must be portable, verifiable, and hard to corrupt
accidentally. Signing requires key management and a trust model.

**Decision.** A bundle is a directory with `manifest.json` and relative source
paths. Every source has size and SHA-256. Analysis verifies fail-closed;
`--allow-unverified` is explicit and emits `LAC-EV-014`. Zip and signatures are
future work.

**Consequences.** Easy to inspect and diff. No protection against a forger who
rewrites manifest and sources; documented. Path traversal and symlinks must be
handled. Large bundles are directories, not single files.

**Alternatives rejected.** Zip (slip risk, no benefit yet); signed manifest
(key management out of scope); no hashes (fails the integrity requirement).

---

#### ADR-005 — Categorical trust states, not a score

**Status:** accepted

**Context.** A numeric "trust score" invites false precision and hides the
reason. Different sources have different roles and failure modes.

**Decision.** Per-source states `trusted`, `degraded`, `suppressed`,
`unavailable`, with reason codes and evidence. Coverage is `observed`, `partial`,
`blind`, `not_collected`.

**Consequences.** Reports are more explanatory but less compressible. Sorting and
summaries use severity/confidence, not a trust number. Analysts must read
reasons.

**Alternatives rejected.** Weighted score (arbitrary weights, no defensible
calibration); Bayesian model (needs priors/ground truth).

---

#### ADR-006 — Declarative expectation catalog + code-defined findings

**Status:** accepted

**Context.** Expectations (what should exist) are data-like and will grow.
Findings need precise code, language, evidence, and tests.

**Decision.** Expectations live in `catalog/expectations.yaml` with a narrow DSL
(three kinds: event presence, fact check, source presence). Finding definitions,
templates, and analyzers live in Python.

**Consequences.** New expectations can be added without code if facts exist; new
finding types require code/spec review. The DSL must stay small; no general
expression language.

**Alternatives rejected.** All-code rules (harder to extend/review); all-YAML
findings (weak typing, template complexity); OPA/Rego (extra runtime, overkill).

---

#### ADR-007 — Offline, deterministic, no LLM

**Status:** accepted

**Context.** Forensic analysis must be reproducible and safe with sensitive
evidence. A network call or model non-determinism undermines both.

**Decision.** No network, no telemetry, no LLM. All time comes from
`AnalysisOptions.now_utc`; output is sorted and byte-stable. Same bundle +
catalog + `--now` → same bytes.

**Consequences.** No natural-language summaries beyond templates; no cloud
enrichment. Determinism tests are mandatory. Analysts can reproduce reports.

**Alternatives rejected.** LLM narrative layer (non-deterministic, privacy risk,
prompt injection); online enrichment (availability, privacy, reproducibility).

---

#### ADR-008 — Self-contained HTML with no JavaScript

**Status:** accepted

**Context.** Reports must be readable offline and safe to open. JavaScript in a
report is an active-content risk and a supply-chain surface.

**Decision.** One HTML file, inline CSS, no scripts, no external assets, CSP
meta, Jinja2 autoescape. Documentation links may point to Microsoft/ATT&CK.

**Consequences.** No interactive filtering in v0.1. Large reports are long
pages. Print-friendly and safe by default.

**Alternatives rejected.** JS dashboard (XSS/supply-chain risk, scope); PDF
(extra dependency, layout issues); external CSS (portability).

---

#### ADR-009 — Read-only PowerShell 5.1 collector

**Status:** accepted

**Context.** Windows hosts have PowerShell 5.1 by default. IR collectors must not
modify evidence. Python on the host is not guaranteed.

**Decision.** Collector is a PowerShell 5.1 script using `Get-WinEvent`,
`Get-WinEvent -ListLog`, `auditpol /r`, registry reads, and file metadata. It
writes only under `-OutputDir`, refuses overwrite, hashes sources, and writes the
manifest last. No clearing, service changes, registry writes, execution, or
network.

**Consequences.** Collection is slower than native EVTX copy and may be blocked
by permissions. The script must be reviewed for destructive commands. Security
channel requires elevation.

**Alternatives rejected.** Binary `.evtx` copy (needs parser); Python collector
(not installed); WEF-only (requires infrastructure).

---

#### ADR-010 — Frozen interfaces and file ownership for parallel agents

**Status:** accepted

**Context.** Multiple agents implement in the same repo. Contract drift and file
conflicts are the main delivery risk.

**Decision.** A0 defines frozen dataclasses/protocols. Each agent owns a path set.
Contract changes require supervisor approval. Reports include commands/evidence.
Gates are run by the supervisor.

**Consequences.** Some work waits for A0. Agents may need workarounds; those are
reported. Parallel worktrees are safe if ownership is respected.

**Alternatives rejected.** Let agents negotiate interfaces (drift); one giant
agent (context overload); code generation from schemas (overkill).

---

#### ADR-011 — Findings must cite evidence and alternatives

**Status:** accepted

**Context.** Absence-based findings are easy to overclaim. Analysts need to
challenge a conclusion.

**Decision.** Every finding has ≥1 evidence ref, a confidence rubric, benign
alternatives, recommendations, and explicit "does not establish" language.
Absence findings are at most medium confidence unless a source was directly
disabled.

**Consequences.** More verbose reports and more test work. Fewer false
certainties. Reviewers can audit each finding.

**Alternatives rejected.** Free-text findings (unverifiable); score-only output
(hides reasoning).

---

#### ADR-012 — Apache-2.0 license

**Status:** accepted

**Context.** The tool may be used by consultancies and integrated into commercial
workflows. A permissive license with patent grant is appropriate.

**Decision.** Apache-2.0.

**Consequences.** Include `LICENSE`, `NOTICE` if needed, and dependency license
review. No copyleft obligation.

**Alternatives rejected.** MIT (no explicit patent grant); GPL (limits
commercial integration).

---

#### ADR-013 — No database or persistence in v0.1

**Status:** accepted

**Context.** Bundles are capped at 1M events; analysis is batch. A database adds
schema migrations, concurrency, and attack surface.

**Decision.** In-memory dataclasses + indexes; reports are files. No SQLite, no
server, no state between runs.

**Consequences.** Memory scales with events (bounded). No incremental analysis or
multi-user case management. Simpler deployment and testing.

**Alternatives rejected.** SQLite (query convenience not needed at this scale);
DuckDB (dependency); server (scope).

---

#### ADR-014 — Report includes method, limits, and catalog hash

**Status:** accepted

**Context.** A finding without method context is hard to review or reproduce.

**Decision.** Every report includes tool version, catalog version/SHA-256,
analysis options, resource limits, and the domain limitations. It includes the
manifest SHA-256 and bundle ID.

**Consequences.** Slightly larger reports; reviewers can reproduce. No absolute
paths or environment data.

**Alternatives rejected.** Minimal report (not auditable); verbose raw evidence
(privacy risk).

---

#### ADR-015 — `--now` controls all report time

**Status:** accepted

**Context.** Golden tests and reproducibility require stable output; wall-clock
timestamps break byte equality.

**Decision.** `AnalysisOptions.now_utc` is the only time source. CLI sets it from
`--now` or the current UTC time. Tests pass a fixed value. Reports include only
`generated_utc` plus evidence times.

**Consequences.** Users who want "current time" get it by default; reproducibility
requires the original `--now` (recorded in the report's reproduction section).

**Alternatives rejected.** Omitting timestamps (loses provenance); allowing
wall-clock in renderers (non-determinism).

---

#### ADR-016 — Explicit event truncation and bounded aggregate retention

**Status:** accepted for the Phase 1 continuation.

**Context.** v0.1 applied the aggregate event cap only after parsing every source.
The report could therefore show more events per source than were retained in
the bundle index, and it did not identify which sources lost events. The
collector likewise stopped at its per-channel limit without marking the source
as partial.

**Decision.** The orchestrator streams parser events into a bounded selector
that retains the earliest events by `(timestamp_utc, source_id, record_uid)`,
the same deterministic ordering used by v0.1. `ParseContext.event_sink` is an
optional additive callback; parsers called without it retain the existing
`ParseResult.events` behavior. When used, emitted events are not duplicated in
`ParseResult.events`. Source event tuples, statistics, and event-derived facts
reflect retained events. Every source that lost valid events gets a
source-specific `event_limit` warning and LAC-EV-015, which degrades (but does
not suppress) that source. Partial source data cannot prove absence: affected
expectations become indeterminate and gap/corroboration rules skip capped
streams.

The collector probes each enabled event channel with a bounded `N+1` query,
writes at most `N` events, and emits `record_count`, `max_events_per_channel`,
and `collection_truncated` in that source's free-form metadata. The flag is
true only when the extra event is observed. A filtered no-match also triggers a
one-event unfiltered access probe; unexpected access errors or an empty probe
despite a nonzero/unknown channel record count become collection failures. No
aggregate cap-hit field is added because each source-level marker is
independently actionable and the analyzer reports each affected source.

**Compatibility.** Existing `Parser.parse(source, path, ctx)` and
`ParseResult.events` callers remain valid. The optional context callback is
additive. Existing `lacuna.bundle/1` manifests remain valid; the three metadata
fields are optional and old bundles are not retroactively assumed to be
complete. Finding ID LAC-EV-015 is additive. Event-limit reports may differ
from v0.1 because per-source counts and trust now reflect the retained
aggregate. No old finding ID, CLI flag, source kind, or report schema is
renamed.

**Alternatives rejected.** Keep all parsed events and merely warn: preserves
the memory defect. Truncate each source independently: does not respect the
aggregate budget. Retain the first events in input order: event order in
exports would affect evidence selection. Add an aggregate collector summary:
duplicates per-source markers and complicates missing-source semantics.

**Consequences.** Memory used for retained event objects is bounded by the
configured aggregate cap, excluding parser buffers and non-event artifacts.
The collector's additional lookahead is one event per query. A cap marker means
the bounded query observed more data than it wrote; it does not imply
intentional suppression or malicious activity.

---

#### Proposed (not v0.1)

- **ADR-P1 — Signed manifests.** Ed25519 signatures over the manifest, key
  distribution via case metadata. Needs a trust model.
- **ADR-P2 — Zip bundles.** Deterministic zip with path validation; opt-in.
- **ADR-P3 — Redaction profiles.** User/path/domain replacement before report
  rendering; must not alter analysis evidence hashes.
- **ADR-P4 — Claim verification adapter.** Accept a claim file and report
  support/conflict using the same evidence model, without becoming CAFE.
- **ADR-P5 — EVTX binary parser.** Optional extra; keep text parser as the
  compatibility baseline.

Do not implement proposed ADRs without a supervisor decision and a new gate.

</details>

<a id="risks"></a>
<details>
<summary>Risks and limitations</summary>

### 11 — Risks, Limitations, and Open Questions

**Status:** living document for v0.1; the supervisor updates accepted risks.
**Rule:** do not hide a known limitation. If it affects a finding, it belongs
here and in the report's method section.

---

#### 1. Risk register

Likelihood/impact: `L`, `M`, `H`. Owner: agent or supervisor.

| # | Risk | L | I | Mitigation | Trigger / test | Owner |
|---|---|---|---|---|---|---|
| R1 | Absence heuristics produce false positives | M | H | Conservative thresholds; witness activity required; clean baseline; confidence caps; alternatives | Builder-generated clean baseline zero high/critical; review of every absence finding | A2/A7 |
| R2 | Findings overclaim intent/compromise | M | H | Language guide; no "attacker"; alternatives; reviewer checklist | Grep report for banned words; A7 review | A2/A7 |
| R3 | CAFE/industry absorbs the niche | M | M | Ship operational tooling; source-centric differentiation; complement claim verification | Competitive review at release | Supervisor |
| R4 | Bundle collection too painful | M | H | Native PowerShell; dry-run; partial collection; clear docs; existing exports supported | Collector smoke test; user guide | A4/A6 |
| R5 | Parser crash/hang on hostile input | M | H | Per-source boundary; limits; defusedxml; security suite; fuzz-lite | Security tests | A1/A5 |
| R6 | 100k events exceed time/memory | M | M | iterparse; indexes; caps; perf test | `project/tests/perf` | A2/A5 |
| R7 | Agent contract drift / file conflicts | M | H | Frozen interfaces; ownership; reports; gates; worktrees | `git diff` ownership check | Supervisor |
| R8 | Collector modifies host or escapes output | L | H | Read-only rules; static checks; review; dry-run; refuse overwrite | Static checks + A7 | A4/A7 |
| R9 | Hash manifest forged with sources | M | H | Document integrity-only; future signing; external timestamp | Docs; ADR-P1 | Supervisor |
| R10 | PII/secrets leak into reports or repo | M | H | Synthetic fixtures; excerpt caps; no messages; privacy docs; grep | Security/privacy review | A5/A6/A7 |
| R11 | HTML/XSS in report | M | H | Jinja autoescape; CSP; no JS; injection tests | `project/tests/security` | A3/A5 |
| R12 | Scope creep delays v0.1 | H | M | Non-goals; wave gates; supervisor rejects extras | Gate review | Supervisor |
| R13 | Overfitting to synthetic fixtures | M | M | Multiple scenarios; property tests; real lab later | Scenario matrix coverage | A2/A5 |
| R14 | Locale/encoding breaks audit/CSV | M | M | Positional CSV; GUID matching; BOM tests; unknown → indeterminate | Ingest tests | A1 |
| R15 | Clock/timezone corrupts ordering | M | M | UTC-only; `--now`; clock finding; explicit timestamps | Unit tests | A0/A2 |
| R16 | Dependency compromise | L | H | Three deps; lockfile; CI; audit; review | `uv.lock`, `pip-audit` | A0/A6 |
| R17 | "Trusted" misread as "complete" | H | M | Definitions; reasons; coverage table; report language | A7 review | A3/A6 |
| R18 | Severity inflation/noise | M | M | Rubric; caps; dedupe; clean baseline | Review of severity distribution | A2/A7 |
| R19 | Windows-only collector limits adoption | M | M | Analyzer cross-platform; JSON format; future collectors | Roadmap | Supervisor |
| R20 | Legal/admissibility overclaim | L | H | No claim; limitations; chain-of-custody note | Docs/review | A6/A7 |

---

#### 2. Known limitations (v0.1)

These are product limitations, not bugs. They must appear in the report method
section.

1. **Heuristics.** Gap/retention/expectation rules are conservative but not
   ground truth. Unusual hosts can produce false positives/negatives.
2. **Point-in-time configuration.** `auditpol` and channel state reflect
   collection time; 4719/service events provide history only when present.
3. **Text exports.** Lacuna trusts the exporter's fidelity. A tool or attacker
   that produces consistently false XML can mislead the analysis.
4. **No binary parsing.** No EVTX, registry hive, `$MFT`, USN, Prefetch content,
   SRUM, or Amcache parsing.
5. **No full anti-forensics coverage.** No USN deletion, Prefetch manipulation,
   memory-resident technique, or comprehensive timestomp detection.
6. **No intent/attribution.** A clear/disable/stop can be authorized
   administration.
7. **Prefetch is weak.** Metadata is used only for coverage/context; it is not
   proof of execution.
8. **Clock trust.** Only events after collection time are flagged; other skew is
   not detected.
9. **Window dependence.** Coverage/collection findings need an explicit window;
   inferred windows limit claims.
10. **No automatic redaction.** Reports may contain usernames, paths, and SIDs.
11. **No signing.** Hashes detect corruption, not forgery.
12. **No claim verification.** Lacuna does not test an examiner's hypothesis.
13. **Windows collector scope.** Selected channels only; no memory/disk images;
    protected logs may be inaccessible.
14. **No legal admissibility.** Tool output is decision support, not a
    certification.
15. **Locale.** Audit names vary; GUIDs are used where possible; unknown GUIDs
    become indeterminate.

---

#### 3. Accepted residual risks

The following are accepted for v0.1 with the stated rationale. The supervisor
must approve changes.

| Risk | Why accepted | Compensating control |
|---|---|---|
| Unsigned manifest | Key management/trust model out of scope | Document; hashes; future ADR-P1 |
| Host can lie consistently | Endpoint trust is out of scope | Cross-source corroboration; external evidence |
| No automatic PII redaction | Redaction policy needs design | Excerpt caps; privacy guidance; future ADR-P3 |
| No binary EVTX parser | Fixture/dependency cost | XML export; future v0.2 |
| No GUI | CLI + static HTML sufficient for v0.1 | HTML report; future |
| Heuristic false positives | Absence reasoning is inherently uncertain | Confidence caps; alternatives; clean baseline |
| Collector requires elevation for Security | Windows design | Record elevation; missing-channel findings |

---

#### 4. Open questions (non-blocking, with defaults)

| Question | Default for v0.1 | Decision point |
|---|---|---|
| Zip bundles? | No; directory only | v0.2/ADR-P2 |
| Sign manifests? | No; document integrity-only | v0.2/ADR-P1 |
| Redaction? | No; privacy guidance | v0.2/ADR-P3 |
| Binary EVTX? | No; XML export | v0.2 |
| HTML interactivity? | No JS | Revisit only with a security review |
| Multiple hosts per report? | No; one bundle | v0.4 |
| Claim verification? | No | v0.3/ADR-P4 |
| Public release? | Owner decides | After G5 |
| Product name "Lacuna"? | Working name | Owner can rename before release |
| License? | Apache-2.0 | ADR-012 |
| Real-world validation corpus? | Synthetic only in repo; authorized lab data outside | v0.2 |

---

#### 5. Assumptions

1. The analyst can run Python 3.11+ and `uv` on the analysis machine.
2. The collector runs on Windows 10/11 with PowerShell 5.1; elevation is
   available for Security/System logs.
3. Bundles are at most 2 GiB and 1M events in v0.1.
4. The analyst can obtain an explicit investigation window; otherwise coverage
   claims are limited.
5. Evidence sources use UTC or can be normalized; the collector exports UTC.
6. The analyst understands that "trusted" means "no trust findings", not
   "complete" or "truthful".
7. The tool is used on authorized evidence only.

If an assumption fails, record it in the report and lower confidence; do not
silently proceed.

---

#### 6. When to stop or pivot

Stop the wave and escalate if:

- Clean fixtures produce high/critical findings that cannot be fixed without
  weakening the model.
- A finding cannot be explained without asserting intent.
- The collector cannot be made read-only/contained.
- The security suite finds a path traversal, XXE, or code execution issue that
  requires an architectural change.
- Agents cannot agree on a frozen interface after two attempts.
- The implementation would require a v0.2 feature to be useful.

Pivot only with a written supervisor decision; update ADRs, docs, and agent
tasks before continuing.

---

#### 7. Post-release monitoring (if released)

- Collect false-positive/negative reports from authorized users.
- Track Windows event/schema changes and Sysmon/PowerShell versions.
- Review dependency advisories.
- Re-run the synthetic corpus on each release.
- Publish limitations with every release; do not market it as a compromise
  detector.

</details>

<a id="glossary"></a>
<details>
<summary>Glossary</summary>

### 12 — Glossary

Terms are defined as Lacuna uses them, not as universal DFIR doctrine.

---

#### Product terms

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

#### Windows and DFIR terms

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

#### Agent and process terms

| Term | Meaning |
|---|---|
| **A0–A7** | Implementation slices: bootstrap, ingest, analysis, surface, collector, hardening, release, review. |
| **G0–G5** | Supervisor gates after the corresponding waves. |
| **`roadmap.md#current-status`** | Human-owned status board; agents never edit it. |
| **`handbook.md#project-history`** | Consolidated chronological summary of historical implementation and acceptance reports. |
| **Frozen contract** | Dataclass/protocol/schema/finding ID/CLI flag that agents may not change without approval. |
| **Ownership** | The path set an agent may edit. |
| **Indeterminate** | Expectation status: data insufficient; no finding emitted. |
| **Not applicable** | Expectation status: its preconditions are false. |

</details>

<a id="repository-overview"></a>
<details>
<summary>Repository overview</summary>

### Repository Overview

This document describes the current Lacuna implementation and repository
layout. It is an orientation guide, not a replacement for the bundle, finding,
CLI, or security contracts in the numbered specifications.

#### What Lacuna does

Lacuna is an offline evidence-trust analyzer for Windows DFIR bundles. It
checks whether collected evidence is intact, parsed, and useful for an
investigation window, then explains which conclusions the available sources
can and cannot support.

It complements collection, artifact extraction, and timeline tools. It is not
a timeline explorer, malware detector, EDR, live-response tool, or verdict that
a host is compromised or clean. Missing telemetry is not treated as proof that
nothing happened.

The current implementation supports seven source kinds, 15 finding types, 10
declarative expectations, and JSON, Markdown, and self-contained HTML reports.

#### How a run works

1. **Verify the bundle.** Lacuna reads `manifest.json`, validates its schema and
   source entries, checks paths and resource limits, then compares each listed
   file's size and SHA-256 with the manifest. Malformed manifests, path escapes,
   and integrity failures fail safely.
2. **Ingest sources.** A parser handles each supported format. It normalizes
   events and facts, records artifacts and warnings, and continues when an
   individual source is malformed. The parser verifies the exact bounded bytes
   it consumes, not a later reopen of the path.
3. **Assess evidence.** The analyzer builds facts and an event index, evaluates
   declarative expectations, and runs direct integrity, coverage, gap,
   corroboration, readiness, and collection checks.
4. **Explain the result.** Findings cite events, facts, artifacts, or integrity
   issues. Source trust states are `trusted`, `degraded`, `suppressed`, or
   `unavailable`; capability coverage is separately described as observed,
   partial, blind, or not collected. Expectations can be satisfied,
   unsatisfied, indeterminate, or not applicable.
5. **Write reports.** Reports include the investigation window, source
   inventory, findings, evidence references, alternatives, limitations, and
   next steps. Supplying the same bundle and fixed `--now` makes report output
   reproducible.

#### Supported inputs

| Source kind | Typical content |
|---|---|
| `evtx_xml` | Windows event log XML exports |
| `auditpol_csv` | `auditpol /r` audit-policy output |
| `channels_json` | Event channel state and record counts |
| `host_json` | Host snapshot, services, and logging configuration |
| `file_listing_json` | File metadata, including Prefetch metadata; file contents are not parsed |
| `reg_text` | Targeted text `.reg` exports for selected configuration |
| `jsonl_events` | Normalized events for synthetic data or supported interoperability |

Inputs are collected into a directory bundle containing `manifest.json` and
the manifest-listed source files. Lacuna does not currently accept ZIP bundles,
binary EVTX files, or registry hives.

#### CLI commands

| Command | Purpose |
|---|---|
| `lacuna version` | Print the installed version. |
| `lacuna verify BUNDLE` | Check the manifest, paths, sizes, and hashes without analysis. |
| `lacuna sources BUNDLE` | Run analysis and print the source-trust inventory. |
| `lacuna analyze BUNDLE -o DIR` | Produce selected JSON, Markdown, and/or HTML reports. |
| `lacuna explain REPORT FINDING-ID` | Explain one finding from a JSON report. |
| `lacuna catalog` | Print the finding and expectation catalogs. |
| `lacuna collect ...` | Create a Windows bundle with the read-only collector. |

Analysis output is written to the explicit output directory, which must be
outside the bundle. The collector's `--dry-run` previews collection without
creating the output directory.

#### Repository map

| Path | Responsibility |
|---|---|
| `src/lacuna/cli.py` | `argparse` parser and stable command dispatch. |
| `src/lacuna/cli_commands/` | Workflows for analyze/sources, verify, explain, catalog, and collect. |
| `src/lacuna/model/` | Bundle, event, fact, finding, ingest, and report data structures; bundle verification. |
| `src/lacuna/ingest/` | Parser protocol, seven source parsers, shared decoding, and bounded ingestion. |
| `src/lacuna/analyze/` | Facts, expectation evaluation, direct findings, integrity, coverage, source assessment, and finalization. |
| `src/lacuna/catalog/` | Built-in declarative expectation catalog. |
| `src/lacuna/report/` | JSON, Markdown, and HTML report writers and the HTML template. |
| `src/lacuna/security/` and `src/lacuna/util/` | Input/path limits, safe XML and text handling, hashing, identifiers, and UTC utilities. |
| `collector/` | Windows PowerShell 5.1 read-only collector and its smoke/event-limit helpers. |
| `packaging/windows/` | PyInstaller one-folder application specification. |
| `scripts/release/` | Windows build, release verification, archive, and measurement tools. |
| `project/tests/` | Unit, CLI integration, golden, security, performance, collector, and packaging tests with synthetic fixtures. |
| `project/docs/` | Product guidance, usage documentation, security requirements, and design contracts. |
| `reports/` | Phase, validation, review, and release evidence. |

#### Technology and operation

- Python `>=3.11`; `uv` manages the development environment and lockfile.
- Runtime dependencies are `defusedxml`, PyYAML, and Jinja2.
- The analyzer runs offline on Windows and Linux. It does not execute content
  from a bundle.
- The PowerShell 5.1 collector is Windows-only and writes exports under its
  requested output directory. It does not clear logs or change services or
  registry settings.
- The current `1.0.0` release candidate portable Windows distribution is a PyInstaller
  one-folder build. Python is not required on the target machine, but the
  executable must stay with its bundled runtime and resources.

#### Trust and limitations

- A matching hash proves consistency with the manifest, not authenticity. A
  bundle whose manifest and files were rewritten together can still be forged.
- Windows 11 validation is documented for specific tested configurations.
  Windows 10 live validation and non-English Windows UI validation were waived;
  compatibility with those configurations is not established.
- The portable distribution is unsigned. Checksums do not prove publisher
  identity, and byte-for-byte reproducibility of the final executable has not
  been established.
- Reports may contain hostnames, usernames, SIDs, and paths. There is no
  automatic redaction.
- Findings are evidence-limited heuristics. They describe source reliability
  and collection gaps, not intent or compromise.

#### Where to start

- [README quickstart](../../README.md) for install, verify, analyze, and collect examples.
- [User guide](./handbook.md#user-guide) for investigator workflows and interpretation.
- [Bundle format](./handbook.md#bundle-format) for accepted input structure.
- [Finding contracts](./handbook.md#findings) for finding semantics and report schema.
- [Security model](./handbook.md#security) and [known risks](./handbook.md#risks) for boundaries and limitations.
- [Portable Windows distribution](./handbook.md#windows-portable) for extraction and standalone use.
- [Product roadmap and maintenance plan](./roadmap.md) for v0.5–v1.0.

The numbered specifications preserve the original frozen interfaces and
design rationale. The current roadmap, `roadmap.md#current-status`, and phase reports describe
later implementation and validation status.

</details>

<a id="user-guide"></a>
<details>
<summary>Investigator user guide</summary>

### Lacuna user guide

Lacuna is for incident responders, DFIR analysts, and reviewers who need to assess evidence reliability before relying on a timeline. It answers three questions:

1. Which sources were collected, intact, and parsed?
2. Which sources cover the investigation window, and when were they blind or suppressed?
3. Given observed activity and configuration, what evidence should exist, and what supports that assessment?

It assesses evidence quality. It does not make a compromise verdict or replace a timeline explorer.

#### Install and prerequisites

Use Python 3.11+ and `uv` for repository development:

```powershell
uv sync --dev
uv run lacuna --help
```

The analyzer works offline on Windows and Linux. Collection uses Windows PowerShell 5.1 and is supported on Windows only. Some channels require elevation. Use only systems you own or are authorized to examine.

#### Collecting a bundle on Windows

First preview the collection plan:

```powershell
uv run lacuna collect --out WS-01-case --start 2026-11-29T00:00:00Z --end 2026-11-30T00:00:00Z --channels Security,System --dry-run
```

Then collect the selected channels:

```powershell
uv run lacuna collect --out WS-01-case --start 2026-11-29T00:00:00Z --end 2026-11-30T00:00:00Z --channels Security,System
```

The output directory must not already contain `manifest.json`. The collector records files it could not obtain in the bundle manifest rather than silently treating them as collected. Run elevated when permitted and required for the selected sources; partial collection is still explicit in the bundle.

The v0.1 collector exports EVTX XML, audit policy, channel state, host snapshot, and Prefetch metadata where available. It does not acquire memory, credentials, binary registry hives, or binary EVTX files, and it does not modify services, logs, or registry settings.

#### Verify and analyze

Verify first:

```powershell
uv run lacuna verify WS-01-case
```

Analyze using an explicit UTC `--now` to make report bytes reproducible:

```powershell
uv run lacuna analyze WS-01-case -o out --format json,md,html --now 2026-11-30T12:00:00Z
```

The output directory must be outside the bundle. Formats are `json`, `md`, and `html`. Use `--fail-on low|medium|high|critical` to return a finding-sensitive exit code; default behavior does not fail on findings. Use `--allow-unverified` only when deliberately analyzing a lab copy after an integrity mismatch; the report records the unverified state and `LAC-EV-014`.

Use `lacuna explain` with a report finding instance ID to inspect one finding:

```powershell
uv run lacuna explain out/report.json LAC-EV-001:1c3e85b591ca
```

`lacuna catalog --json` prints the implemented finding and expectation catalogs. `lacuna sources` prints the source inventory and trust states.

##### Exit codes

| Code | Meaning |
|---:|---|
| 0 | Command completed; analysis did not meet the selected `--fail-on` threshold. |
| 2 | Usage or invalid option. |
| 3 | Invalid bundle, manifest, path, or integrity failure. |
| 4 | Analysis, catalog, or report failure. |
| 10 | Analysis completed and met the selected finding threshold. |

#### Reading reports

- **Summary** gives source and finding counts and the strongest judgments.
- **Findings** state what evidence shows, what it does not show, benign alternatives, and next steps. Each finding cites event, artifact, fact, or integrity evidence.
- **Source inventory** lists kind, parse counts, coverage, trust state, and reasons.
- **Expectations** explain whether expected evidence was satisfied, unsatisfied, indeterminate, or not applicable.
- **Coverage** summarizes capabilities as observed, partial, blind, or not collected.
- **Method** records the analysis window, catalog, and configured limits.

HTML is self-contained, has a restrictive Content Security Policy, and contains no JavaScript or externally loaded assets. Treat every format as sensitive case material.

#### Interpreting states and findings

`trusted` means the source was collected, parsed, covers the assessed window, and has no integrity finding. It does not mean complete or truthful. `degraded` means some part of the source is less usable. `suppressed` means evidence indicates clearing or stopping. `unavailable` means the source is absent, cannot be parsed, or cannot be verified.

`indeterminate` means preconditions or evidence are insufficient to decide whether an expectation holds. It is not a clean result. Severity describes potential impact on evidence trust; confidence describes support for the finding from available evidence. Read both with the evidence and alternatives.

#### Common workflows

##### Security log clear

An event such as Security 1102 supports a finding that the Security log was cleared. The report identifies the affected source and explains that prior Security evidence may be unavailable. It does not identify who cleared it or establish intent.

##### Missing 4688

Absence of 4688 alone is not enough. Lacuna evaluates audit policy and observed execution evidence before evaluating the expectation. If prerequisites are unknown, the result remains indeterminate.

##### Sysmon stopped

Sysmon service or configuration evidence can suppress that source for a period. A suppression finding applies to the affected source; it does not invalidate every source on the host.

##### Audit policy changed

An audit-policy change is interpreted alongside current policy and activity evidence. The report describes the policy transition and its telemetry implications, not an actor or motive.

##### Missing source

Collection failures are recorded as unavailable sources and may produce collection findings. Collect an independent source or rerun the authorized collection with the required access; do not convert absence into evidence of inactivity.

#### Troubleshooting

- **PowerShell execution policy:** the wrapper uses `-ExecutionPolicy Bypass` for its bundled script. Follow your organization's policy and execution controls.
- **Access denied:** rerun only when authorized and with the access required for that source; the collector records partial failures.
- **Channel not found:** confirm the channel exists on that Windows version; unsupported or unavailable channels remain missing.
- **Large logs:** collection is bounded by the requested time window and `--max-events-per-channel`; increase limits only when the collection plan and disk capacity permit.
- **Locale or encoding issue:** supported exports use explicit decoding and parse warnings. Preserve original files and inspect warnings rather than editing evidence in place.
- **Hash mismatch:** stop and preserve the bundle. Do not silently modify the manifest. If analyzing a deliberate lab copy, `--allow-unverified` reports the integrity issue explicitly.

#### Privacy, limitations, and non-goals

Reports may contain hostnames, usernames, SIDs, paths, and short evidence excerpts. Store and share them through approved case channels. v0.1 has no automatic redaction, manifest signing, binary EVTX/registry parsing, GUI, live response, or claim-level verification. Hash verification proves consistency with the manifest, not authenticity. Lacuna makes no admissibility claim. See [the limitations and risks](handbook.md#risks) and [security model](handbook.md#security).

</details>

<a id="windows-portable"></a>
<details>
<summary>Portable Windows distribution</summary>

### Portable Windows distribution

The Lacuna `1.0.0` Windows distribution is a console application packaged
as a self-contained folder. It includes a Python runtime, the locked runtime
dependencies, the expectation catalog, HTML template, and collector script.
Python is not required on the machine that runs the distribution.

#### Extract and verify

Obtain both the ZIP and its `.sha256` sidecar from a trusted distribution
channel. The checksum detects an altered archive only when the expected
checksum itself is trusted; the release is not Authenticode-signed.

In PowerShell, check the archive checksum before extracting:

```powershell
$archive = '.\Lacuna-1.0.0-win-x64.zip'
$expected = (Get-Content -LiteralPath "$archive.sha256" -Raw).Trim().Split(' ')[0]
$sha = [System.Security.Cryptography.SHA256]::Create()
$stream = [System.IO.File]::OpenRead($archive)
try {
  $actual = [System.BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
} finally {
  $stream.Dispose()
  $sha.Dispose()
}
if ($actual -ne $expected) { throw 'Lacuna archive checksum mismatch.' }
```

Extract the complete folder to a location you control. Do not copy just
`Lacuna.exe`; its `_internal` runtime and resource files are required.

```powershell
Expand-Archive -LiteralPath $archive -DestinationPath 'C:\Tools\Lacuna'
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File 'C:\Tools\Lacuna\Lacuna\Verify-LacunaRelease.ps1' `
  -ReleaseDirectory 'C:\Tools\Lacuna\Lacuna'
```

The verifier checks the release manifest, per-file sizes and SHA-256 digests,
checksum inventory, path containment, reparse points, and unexpected files.
It is a local integrity check, not a digital signature or proof of origin.

#### Run

Use the executable from PowerShell or Command Prompt. Quote paths containing
spaces or non-ASCII characters:

```powershell
& 'C:\Tools\Lacuna\Lacuna\Lacuna.exe' --help
& 'C:\Tools\Lacuna\Lacuna\Lacuna.exe' version
& 'C:\Tools\Lacuna\Lacuna\Lacuna.exe' verify 'D:\Cases\Case 01'
& 'C:\Tools\Lacuna\Lacuna\Lacuna.exe' analyze 'D:\Cases\Case 01' `
  -o 'D:\Cases\Case 01\lacuna-report' `
  --format json,md,html `
  --now 2026-11-30T12:00:00Z
```

The analyzer works offline. Verification writes no files. Analysis writes only
the selected reports to the explicit `-o` directory; it does not write into the
bundle or the executable directory. The same bundle and `--now` produce
deterministic report content.

The `collect` command is Windows-only and still requires Windows PowerShell
5.1, which is included with supported Windows versions. It exports only to its
explicit `--out` directory. A dry run writes nothing:

```powershell
& 'C:\Tools\Lacuna\Lacuna\Lacuna.exe' collect `
  --out 'D:\Cases\WS-01 bundle' `
  --start 2026-11-29T00:00:00Z `
  --end 2026-11-30T00:00:00Z `
  --channels Security,System `
  --dry-run
```

Run as a standard user unless the collection scope requires additional
permissions. The executable does not require administrator privileges. A
standard-user collector run can report inaccessible sources rather than
silently treating them as empty.

#### Read the reports

- `report.json` is the machine-readable result.
- `report.md` is a text summary suitable for review.
- `report.html` is self-contained and intended to open offline.

Read each finding with its cited evidence, alternatives, limitations, and next
collection step. A missing event does not establish that nothing happened.
Trust states describe the source and its limits; they are not a host-compromise
verdict. Reports can include hostnames, usernames, SIDs, and evidence paths;
handle them as sensitive case data.

#### Common errors

- **Archive checksum mismatch:** do not extract or run it. Obtain the archive
  and expected checksum again through an authorized channel.
- **Release verification failed:** preserve the distribution as received and
  obtain a fresh copy. Do not patch individual executable or runtime files.
- **Access denied or source unavailable:** the current account may not have
  permission to read that evidence. Review the report's collection and
  integrity state; do not infer an empty source.
- **Path not found:** quote the complete path and verify that the whole
  `Lacuna` folder was extracted.
- **Windows warns about an unknown publisher:** this development distribution
  is unsigned. Verify its checksum against a trusted expected value before
  running it; no publisher identity is asserted.
- **Collector command is unsupported:** run on Windows and ensure
  `powershell.exe` is available. The packaged executable does not bundle
  PowerShell.

#### Build and limitations

Build from the repository root on Windows:

```powershell
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass `
  -File .\scripts\release\build_windows.ps1
```

The default output directory is
`dist\v1.0.0\windows\release-x64`. The build refuses a non-empty output
directory; use a different new path below `dist` for another build.

Add `-Offline` to prohibit package-index access; all pinned build wheels must
already be available to `uv`. The build dependency group is separate from the
runtime dependencies.

This is a portable one-folder distribution, not a signed installer or a
single-file self-extracting executable. It uses no one-file temporary
extraction. Keep the executable and `_internal` directory together. Do not
place the distribution where untrusted users can replace files; verify it
before use. The analyzer makes no network requests, but Windows security
software may inspect or quarantine an unsigned executable.

Windows 11 x64 is the validated distribution target. Windows 10 live
validation was waived; Windows 10 compatibility remains unverified. A French
regional-culture test does not validate a non-English Windows UI. The
distribution has no code signature, automatic updates, report redaction,
bundle authenticity signature, or legal-admissibility claim.

### V09 compatibility matrix

The following cells are evidence-backed; all other environment combinations
remain unknown.

| Environment | Build | Python | Privilege | Culture/UI | Package mode | Evidence |
|---|---:|---|---|---|---|---|
| Windows 11 Pro x64 | 26300 | 3.11.16 repository venv | standard user | en-US / en-US | source-tree and synthetic portable-release tests | Host run in this V09 pass |
| Windows 11 Pro x64 host / Sandbox guest | 26300 host / 26100 guest | 3.11.16 repository base Python | WDAGUtilityAccount | host en-US; guest locale/UI not recorded | disposable Sandbox with networking disabled | Guest bootstrapper and 51 analyzer tests passed; host verified result and remote-session closure |

Windows Sandbox is an additional isolated compatibility test, not evidence for
Windows 10 host compatibility, non-English Windows UI, elevated collection, or
an authenticated live host. Its Windows 10 Enterprise guest image does not
establish support for a Windows 10 host. The 100k-event test is a representative
synthetic upper-bound check; its 20-second safety bound and memory ceilings
remain fixed.

</details>

<a id="design-notes"></a>
<details>
<summary>Design notes</summary>

### Lacuna design notes

Lacuna is a source-centric evidence trust layer for Windows DFIR. It assesses whether the collected sources can support a timeline or other downstream analysis. The product goals, frozen interfaces, and detailed data model live in the [product definition](handbook.md#product), [architecture](handbook.md#architecture), and [domain contract](handbook.md#domain-model).

#### Architecture and data flow

The implementation keeps verification, parsing, analysis, and reporting separate:

```text
bundle → verify paths/hashes → parse each source → facts/event index
       → expectations + direct analyzers → findings/coverage → reports
```

Verification fails closed for malformed manifests, path escapes, and hash mismatches. Parsers handle sources independently so one malformed file does not stop analysis of other sources. Expectations and direct analyzers use the normalized event and fact model; report writers consume the report model. See [architecture and interfaces](handbook.md#architecture).

#### Design choices

- **Categorical trust:** trusted, degraded, suppressed, and unavailable have distinct meanings and reasons. A percentage score would imply precision the evidence cannot support.
- **Text exports:** v0.1 handles native text exports and normalized event JSONL. Binary EVTX and registry parsing are deferred; text inputs are inspectable and testable without real host data.
- **Offline and deterministic:** analysis has no network behavior. Time is explicit through `--now`; sorted data and stable IDs support reproducible reports.
- **Evidence-linked findings:** every finding cites an event, artifact, fact, or integrity issue and states limitations and benign alternatives. Missing data yields indeterminate analysis where appropriate.

#### Interfaces and extension points

Public data models, parser/analyzer/report protocols, source-kind strings, finding IDs, CLI flags, exit codes, and report schemas are frozen for v0.1. Review [the architecture contract](handbook.md#architecture) and [decision records](handbook.md#decisions) before proposing an interface change.

To add a parser, define behavior and size limits for one supported source kind, register it through the ingest registry, and add valid, malformed, empty, encoding, and boundary tests using synthetic builders. To add an expectation, extend the validated catalog schema only with approval, define its facts and indeterminate conditions, and test satisfied, unsatisfied, and unavailable cases. A new finding needs evidence references, alternatives, limitations, a stable ID, and positive/negative scenarios. A report format must preserve the report model and deterministic serialization.

Do not execute bundle content, fetch external schemas, add runtime dependencies, or silently revise a frozen contract.

#### Testing and security

Tests are layered across unit, CLI integration, golden, security, performance, and Windows collector behavior. The synthetic scenario matrix in [test strategy](handbook.md#testing) covers clear events, weakened policy, service stops, gaps, retention, missing events, collection failures, parse failures, and integrity failures.

The analyzer treats bundles and report values as untrusted. Path containment, hash verification, parser limits, safe XML/YAML, escaping, and side-effect tests implement the threat model in [security](handbook.md#security). Security controls reduce risk but do not make a parser bug impossible; review [known risks](handbook.md#risks).

#### Deliberately deferred

Binary EVTX and registry parsing, zipped bundles, report signing, redaction profiles, a GUI, databases, live response, fleet collection, cloud APIs, LLM use, and claim-level verification are outside v0.1. See [decision records](handbook.md#decisions) and the [roadmap](roadmap.md); these are not release promises.

</details>

## Project history

<a id="project-history"></a>
<details>
<summary>Consolidated implementation and acceptance history through 2026-12-01</summary>

### Lacuna Project History

**Coverage:** project reports through 2026-12-01  
**Current implementation baseline:** `1.0.0`  
**Current gate status:** [roadmap](roadmap.md#current-status)  
**Active roadmap and backlog:** [roadmap](roadmap.md)

This is a consolidated chronology of 36 historical reports. It preserves
milestone outcomes, important implementation changes, recorded verification,
decisions, and limitations; it is not a verbatim archive. Historical test
results are reported as they were recorded and have not been rerun for this
summary. Use the current gate board and roadmap for present-day status.

#### Foundation and v0.1

The initial implementation was delivered through A0–A6: project and package
setup, frozen models and bundle verification, seven source parsers, analysis
and expectation evaluation, JSON/Markdown/HTML reports and CLI commands, the
read-only PowerShell collector, security hardening, and the release-facing
documentation. Reports record A0 and A6 as `DONE`; A1–A5 as
`DONE_WITH_DEVIATIONS`.

The first independent v0.1 review initially identified three medium issues.
The later review record says the issues were fixed and re-verified, and also
records a direct-analyzer API defect found through scenario testing as fixed.
Its final verdict was `PASS`. The historical results are not a claim that the
current v1 candidate gate has passed.

**Consolidated records:** A0–A6 implementation reports and the v0.1
independent review.

#### Phase 1 validation and closure

The early v0.1.1 validation was `BLOCKED` by collection and ingestion
completeness defects, including aggregate event retention and per-channel cap
visibility. Follow-up work records bounded deterministic event retention,
explicit truncation metadata, exact bounded-source-byte verification, and
structured PowerShell native-error classification. It also records corrected
handling of unknown audit-policy values.

Controlled Windows 11 evidence records successful verification and analysis
of an elevated 8-source bundle and a standard-user 5-source bundle on Windows
11 Enterprise build 26100 with Windows PowerShell 5.1.26100.9818. A separate
run exercised per-user `fr-FR` regional culture, UTC handling, a non-UTC time
zone, a Unicode output path, and synthetic accented text. The Windows UI
remained English.

The later owner-approved closure is `ACCEPTED WITH DOCUMENTED DEVIATIONS`.
Windows 10 live validation and non-English Windows UI validation were waived,
not performed. Windows 10 compatibility therefore remains unverified. Earlier
reports and the pre-closure backlog retain their historical `BLOCKED` wording;
the closure supersedes that wording for the Phase 1 disposition, not for the
underlying support evidence.

Recorded automated evidence includes 160 tests passed and 2 skipped, Ruff and
Mypy passing, offline lock/build checks, and clean-bundle verification. The
100k-event benchmark was recorded at 3.58 seconds, 136.1 MiB Python peak
memory, and 371.5 MiB process peak RSS. The skips were symlink tests unavailable
under the recorded Windows permissions.

**Consolidated records:** v0.1.1 validation, continuation, and Sandbox
validation; Phase 1 validation backlog and closure.

#### v0.2 hardening

The v0.2 report records closing the verify/read race by checking the exact
bounded source buffer consumed by each parser, and distinguishing access or
privilege errors, missing channels, and unrelated collector failures through
structured error data. Version metadata and related tests and goldens were updated
to `0.2.0.dev0`; no runtime dependency was added.

The recorded full suite was 160 passed and 2 skipped. The Phase 1 blocker text
in this report predates the later owner-approved closure above. The synthetic
performance workload was explicitly not presented as evidence for arbitrary
bundle sizes.

**Consolidated records:** v0.2 implementation report and research/decision
record.

#### v0.3 reporting acceptance

The v0.3 work added HTML contents navigation, evidence-to-source links,
expectation and coverage links to finding sections, and finding instance IDs
in the Markdown expectation table. The final acceptance audit records
`ACCEPTED WITH DOCUMENTED DEVIATIONS` for `0.3.0.dev0`; Phase 4 had not yet
started at that point.

The acceptance audit recorded 166 passed and 2 skipped in the full suite. It
ran the existing 100k-event benchmark three times: 4.16, 3.85, and 3.83
seconds; the median was 3.85 seconds, with 136.1 MiB Python peak and 371.2
MiB process peak RSS. It noted timing variability and did not attribute the
difference from the Phase 2 result solely to environment. Report security,
JSON preservation, restrictive CSP, and navigation targets were also checked.

Windows 10 and non-English Windows UI remained unvalidated. Bidi formatting
controls remained an acknowledged display-order limitation, not an executable
content issue.

**Consolidated records:** v0.3 implementation, research/decision, and final
acceptance reports.

#### v0.4 Windows distribution

The v0.4 work delivered a Windows x64 PyInstaller one-folder distribution,
offline build automation, a 39-payload-file release manifest, checksums,
deterministic ZIP creation, a PowerShell integrity verifier, packaging tests,
and investigator documentation. The extracted package and standalone
executable were tested on Windows 11 Pro x64 under a standard-user token.

The packaging security review reported no reportable vulnerabilities in its
scoped review. The phase report records 174 passed and 3 skipped; Ruff, Mypy,
offline lock verification, offline wheel/sdist builds, and clean-bundle
verification passed in that recorded run. Symlink/reparse tests were skipped
because the Windows token lacked the required privilege.

The recorded acceptance was `ACCEPTED WITH DOCUMENTED DEVIATIONS`. The
development package was unsigned, full executable-build reproducibility was
not established, and Windows 10/non-English Windows UI support remained
unverified. The artifact was not published or released.

**Consolidated records:** v0.4 Phase 4, Windows validation, packaging security
review, and release reproducibility reports.

#### Repository refactor and remediation

The architecture baseline found a working domain-oriented `src/lacuna`
package, then proposed focused changes to CLI workflow boundaries, analysis
helpers, test organization, and release tooling. The migration record says
contracts and pre-existing work were preserved; validation records unchanged
golden output and passing scoped security, deterministic-output, and
performance checks.

The first independent post-refactor review returned `REMEDIATION REQUIRED`.
It listed report-staging and console/Markdown sanitization issues, malformed
nested `explain` data, inaccurate source reasons, an undocumented event-limit
reason, ingest coverage below its floor, repository formatting differences,
and broad Mypy suppressions. The subsequent remediation report records fixes
for the security/report and nested-input findings; corrected source reasons
for events 104/1102 and service interruption; and supervisor approval of the
additive `event_limit_reached` reason. It also records ingest coverage rising
from 80.25% to 85.27%.

The remediation validation records 185 passed and 3 skipped, passing Ruff
lint/Mypy, focused security and golden tests, offline builds, and the clean
bundle check. Its independent review accepted the remediation-specific scope
with documented deviations. It did not issue a new whole-tree acceptance.
The gate audit at that time recorded 20 files needing Ruff formatting, five
file-wide Mypy suppressions, and 282 CRLF-related `git diff --check` markers
in four already-dirty files. A follow-up working-tree validation on
2026-12-01 passed Ruff formatting, Mypy without those suppressions, and
whitespace checks. That follow-up did not provide the fresh independent
whole-tree acceptance that remains required.

The release-gate audit recommends holding formal whole-repository acceptance
and public release until the supervisor reconciles status records and a fresh
read-only review covers the complete final tree. This does not revoke the
separate v0.4 milestone acceptance.

**Consolidated records:** repository architecture audit, target architecture,
migration and validation reports, independent refactor review, remediation
baseline/report/validation, project status, and release-gate audit.

#### v1 baseline and current direction

The v1 baseline documented defects B-01 through B-08, then later status
reconciliation records B-01 through B-07 as fixed or delivered. B-08 remains
partially evidenced: Windows 10 and non-English Windows UI are unverified.
The baseline also recorded a `0.4.0.dev0` development build and did not claim a
public release.

The current roadmap sequences v0.5 analysis quality, v0.6 evidence
sources/collection, v0.7 correlation, v0.8 reporting/usability, v0.9
compatibility/performance/reliability, v1.0 release candidate, then a separate
post-v1 audit. Current status and cumulative disposition are maintained in
[the roadmap](roadmap.md).

The next-milestone and documentation-proposal records informed the current
roadmap structure. The worktree-provenance record captured the prior dirty
state and reported no reset, commit, push, tag, publication, or deployment at
that capture.

**Consolidated records:** v1 baseline, next-milestone plan, supervisor
documentation proposals, and worktree provenance.

#### Scope of consolidation

The 36 historical records represented above are grouped here to make
consolidation coverage explicit. Their former standalone files have been
retired; this list is an inventory, not a set of links to retained originals.

| Group | Former records |
|---|---|
| Foundation and v0.1 review (8) | `A0.md`–`A6.md`, `review.md` |
| Phase 1 (5) | `v0.1.1-validation.md`, `v0.1.1-phase1-continuation.md`, `v0.1.1-sandbox-validation.md`, `phase1-validation-backlog.md`, `phase1-closure.md` |
| v0.2 (2) | `v0.2-phase2.md`, `v0.2-research-and-decisions.md` |
| v0.3 (3) | `v0.3-phase3.md`, `v0.3-research-and-decisions.md`, `v0.3-final-acceptance.md` |
| v0.4 (4) | `v0.4-phase4.md`, `v0.4-windows-validation.md`, `v0.4-packaging-security-review.md`, `v0.4-release-reproducibility.md` |
| Architecture and refactor (5) | `repository-architecture-audit.md`, `repository-target-architecture.md`, `repository-refactor-migration.md`, `repository-refactor-validation.md`, `repository-independent-review.md` |
| Remediation and governance (9) | `review-remediation-baseline.md`, `review-remediation.md`, `review-remediation-validation.md`, `project-status.md`, `release-gate-audit.md`, `next-milestone-plan.md`, `supervisor-documentation-proposals.md`, `v1-baseline.md`, `worktree-provenance.md` |

Total: **36 historical reports**.

</details>
