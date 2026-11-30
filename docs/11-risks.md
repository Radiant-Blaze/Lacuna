# 11 — Risks, Limitations, and Open Questions

**Status:** living document for v0.1; the supervisor updates accepted risks.
**Rule:** do not hide a known limitation. If it affects a finding, it belongs
here and in the report's method section.

---

## 1. Risk register

Likelihood/impact: `L`, `M`, `H`. Owner: agent or supervisor.

| # | Risk | L | I | Mitigation | Trigger / test | Owner |
|---|---|---|---|---|---|---|
| R1 | Absence heuristics produce false positives | M | H | Conservative thresholds; witness activity required; clean baseline; confidence caps; alternatives | Builder-generated clean baseline zero high/critical; review of every absence finding | A2/A7 |
| R2 | Findings overclaim intent/compromise | M | H | Language guide; no "attacker"; alternatives; reviewer checklist | Grep report for banned words; A7 review | A2/A7 |
| R3 | CAFE/industry absorbs the niche | M | M | Ship operational tooling; source-centric differentiation; complement claim verification | Competitive review at release | Supervisor |
| R4 | Bundle collection too painful | M | H | Native PowerShell; dry-run; partial collection; clear docs; existing exports supported | Collector smoke test; user guide | A4/A6 |
| R5 | Parser crash/hang on hostile input | M | H | Per-source boundary; limits; defusedxml; security suite; fuzz-lite | Security tests | A1/A5 |
| R6 | 100k events exceed time/memory | M | M | iterparse; indexes; caps; perf test | `tests/perf` | A2/A5 |
| R7 | Agent contract drift / file conflicts | M | H | Frozen interfaces; ownership; reports; gates; worktrees | `git diff` ownership check | Supervisor |
| R8 | Collector modifies host or escapes output | L | H | Read-only rules; static checks; review; dry-run; refuse overwrite | Static checks + A7 | A4/A7 |
| R9 | Hash manifest forged with sources | M | H | Document integrity-only; future signing; external timestamp | Docs; ADR-P1 | Supervisor |
| R10 | PII/secrets leak into reports or repo | M | H | Synthetic fixtures; excerpt caps; no messages; privacy docs; grep | Security/privacy review | A5/A6/A7 |
| R11 | HTML/XSS in report | M | H | Jinja autoescape; CSP; no JS; injection tests | `tests/security` | A3/A5 |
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

## 2. Known limitations (v0.1)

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

## 3. Accepted residual risks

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

## 4. Open questions (non-blocking, with defaults)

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

## 5. Assumptions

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

## 6. When to stop or pivot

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

## 7. Post-release monitoring (if released)

- Collect false-positive/negative reports from authorized users.
- Track Windows event/schema changes and Sysmon/PowerShell versions.
- Review dependency advisories.
- Re-run the synthetic corpus on each release.
- Publish limitations with every release; do not market it as a compromise
  detector.
