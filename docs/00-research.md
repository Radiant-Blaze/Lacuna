# 00 — Research, Landscape, and Concept Selection

**Date:** 2026-11-30
**Author:** product discovery pass
**Status:** decision record; supersedes no prior work

---

## 1. Method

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

## 2. What the landscape looks like

### 2.1 Extraction and timelines are commoditized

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

### 2.2 Evidence trust is becoming a research topic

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

### 2.3 Log-tampering detection exists, but at event granularity

Splunk Security Content ships an "Windows Audit Policy Tampering" analytic story
and detections for audit policy changes and log clearing. Elastic ships a
"Windows Event Logs Cleared" rule. Lumu documents commercial log-tampering
detection. CISA's eviction guidance recommends monitoring audit-policy changes.

These are per-detection rules inside a SIEM. They do not:

- verify the integrity of an offline evidence bundle,
- inventory every source's coverage and parse health,
- evaluate whether expected evidence should exist given host configuration, or
- produce a portable, explainable trust assessment for an investigation.

### 2.4 Agent-artifact forensics is adjacent

**AgentDFIR (2026)** collects and analyzes Claude Code, Codex, Cursor, and
similar agent transcripts, with evidence states, collection-health verdicts, and
MITRE coverage. It is an important adjacent product: it proves that
evidence-first framing and "what the source cannot tell you" language resonate.
It is scoped to AI-agent artifacts, not to Windows event-log and host telemetry
trust. Lacuna should cite it as prior art, not compete with it.

### 2.5 SIEM "log source health" is operational, not forensic

SIEMs monitor ingestion lag and agent heartbeats. That is a different question:
"is the pipeline receiving data now?" Lacuna asks, "was this evidence source
capable of supporting this historical conclusion, and what proves otherwise?"

---

## 3. Candidate concepts

| # | Concept | Usefulness | Originality | Depth | Feasibility | Testability | Durability | Total |
|---|---|---|---|---|---|---|---|---|
| 1 | **Windows evidence-trust analyzer** (chosen) | 5 | 4 | 4 | 5 | 5 | 5 | **28** |
| 2 | Agent runtime capability profiler + IFC firewall | 5 | 3 | 4 | 5 | 5 | 4 | 26 |
| 3 | Browser-extension capability auditor | 4 | 3 | 3 | 4 | 4 | 4 | 22 |
| 4 | CI/CD workflow supply-chain scanner | 4 | 2 | 3 | 4 | 5 | 3 | 21 |
| 5 | Detection-as-code coverage compiler | 4 | 2 | 3 | 3 | 4 | 3 | 19 |
| 6 | Cloud IAM attack-path analyzer | 3 | 2 | 3 | 3 | 3 | 3 | 17 |

### 3.1 Why not the agent runtime firewall?

Strong problem, and a strong runner-up. The space is crowded and moving fast:
Microsoft publishes an MCP security-gateway specification and an Agent
Governance Toolkit; AWS documents AgentCore policy; academic work includes
MiniScope, MCP-Secure, and PEP-style runtime enforcement; vendors sell MCP
gateways and taint analysis. A credible product would need to pick a narrow
differentiator (for example, learn-then-lock capability synthesis), integrate
with rapidly changing agent frameworks, and compete on distribution. It is
buildable, but v0.1 would be judged against a flood of similar demos.

### 3.2 Why not the browser-extension auditor?

Real enterprise need: extensions are rarely inventoried, permissions are broad,
and ownership can change silently. But enterprise vendors already sell extension
visibility and control, the open-source scanners are weak mainly because static
analysis of obfuscated JavaScript is hard, and the result is often a permission
score rather than a defensible finding. Feasible, but less distinctive and less
aligned with the available Windows/DFIR context.

### 3.3 Why not the CI/CD scanner?

Excellent existing tools: `zizmor`, `poutine`, `actionlint`, and Scorecard cover
the high-value checks. A new entrant would need a new analysis angle, and the
scope is broad (many CI systems). Low originality, high maintenance.

### 3.4 Why not the detection-coverage compiler?

Sigma, ATT&CK, DeTT&CT, Atomic Red Team, and vendor content already dominate the
mapping space. Coverage numbers are notoriously easy to generate and hard to
validate. The product would be a mapping exercise unless it modeled telemetry
configuration, which is close to Lacuna's expectation engine but with more
competition and less direct evidence.

---

## 4. Selected concept

### 4.1 Thesis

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

### 4.2 Differentiation

| Existing approach | What it does | What Lacuna adds |
|---|---|---|
| Plaso / Timesketch / Hayabusa | Extract, timeline, detect | Source-level trust and coverage assessment before conclusions |
| Velociraptor / KAPE | Collect and query endpoints | Portable, offline bundle assessment with expectations and evidence |
| SIEM rules | Detect a clear event or audit change | Bundle-level context, cross-source expectations, explainable blind spots |
| CAFE | Verify examiner-supplied claims | Source-centric assessment that does not require a claim; operational CLI/collector |
| AgentDFIR | Forensic analysis of agent artifacts | General Windows telemetry trust, not agent transcripts |
| Log-source health monitoring | Is ingestion working now? | Was this historical evidence capable of supporting this conclusion? |

### 4.3 Why this is not a clone

- The primary object is a **source trust state**, not an event or a claim.
- The primary output is **what cannot be concluded**, with evidence.
- The engine is driven by an **expectation catalog** over host configuration and
  observed activity, not by signatures.
- The deliverable is a **portable bundle + deterministic report** that another
  analyst can reproduce offline.
- It is deliberately complementary to claim verification and timeline tools;
  v0.2 can consume their outputs.

### 4.4 What would falsify the thesis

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

## 5. Product implications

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

## 6. Source list

### DFIR and evidence trust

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

### Evidence suppression and detection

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

### Adjacent and rejected candidates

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

## 7. Decision

Proceed with **Lacuna**: an offline, source-centric evidence-trust analyzer for
Windows DFIR bundles. v0.1 is deliberately narrow: seven text source kinds,
fourteen finding types, ten expectations, three report formats, one read-only
collector, deterministic tests. The rest is backlog.

The design that follows is in `docs/01-product.md` through
`docs/12-glossary.md`. Implementation contracts are frozen in
`docs/03-architecture.md`, `docs/04-bundle-format.md`, `docs/05-findings.md`,
and `docs/06-cli-ux.md`.
