# 10 — Architecture Decision Records

Status values: `accepted`, `superseded`, `proposed`.
Each ADR is a decision already made for v0.1 unless marked proposed.

---

## ADR-001 — Build an evidence-trust analyzer, not another extractor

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

## ADR-002 — Python 3.11+, stdlib-first, three runtime dependencies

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

## ADR-003 — Text/native exports only in v0.1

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

## ADR-004 — Directory bundle + SHA-256 manifest; no zip or signature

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

## ADR-005 — Categorical trust states, not a score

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

## ADR-006 — Declarative expectation catalog + code-defined findings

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

## ADR-007 — Offline, deterministic, no LLM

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

## ADR-008 — Self-contained HTML with no JavaScript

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

## ADR-009 — Read-only PowerShell 5.1 collector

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

## ADR-010 — Frozen interfaces and file ownership for parallel agents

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

## ADR-011 — Findings must cite evidence and alternatives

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

## ADR-012 — Apache-2.0 license

**Status:** accepted

**Context.** The tool may be used by consultancies and integrated into commercial
workflows. A permissive license with patent grant is appropriate.

**Decision.** Apache-2.0.

**Consequences.** Include `LICENSE`, `NOTICE` if needed, and dependency license
review. No copyleft obligation.

**Alternatives rejected.** MIT (no explicit patent grant); GPL (limits
commercial integration).

---

## ADR-013 — No database or persistence in v0.1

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

## ADR-014 — Report includes method, limits, and catalog hash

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

## ADR-015 — `--now` controls all report time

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

## Proposed (not v0.1)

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
