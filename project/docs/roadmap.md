# Lacuna Roadmap

**Canonical plan and gate board**  
**Baseline:** `0.4.0.dev0` development build  
**Status snapshot:** 2026-12-01  
**Release status:** not publicly released

This file combines milestone order, current status, task scopes, acceptance
evidence, and the cumulative backlog. It replaces the former roadmap,
supervisor board, and per-milestone assignment pages. The [handbook](./handbook.md)
contains product and implementation contracts plus the historical chronology.

## Current status

| Area | Status | Evidence and limits |
|---|---|---|
| Phase 1 | `ACCEPTED WITH DOCUMENTED DEVIATIONS` | Windows 11 elevated/standard-user collection and per-user `fr-FR` culture are recorded for tested configurations. Windows 10 and non-English Windows UI were waived, not tested. |
| v0.2 | `DONE_WITH_DEVIATIONS` | Exact bounded source bytes and structured collector error classification were recorded. |
| v0.3 | `ACCEPTED WITH DOCUMENTED DEVIATIONS` | Report navigation and deterministic output were delivered; benchmark variance is documented. |
| v0.4 | `ACCEPTED WITH DOCUMENTED DEVIATIONS` | Windows x64 package was tested on Windows 11. The development package is unsigned and executable reproducibility is not established. |
| Repository refactor | Remediation-specific acceptance only | The remediation review accepted its scoped changes; a fresh whole-tree acceptance is not established. |
| V05–V10 | `NOT STARTED` | Milestone gates must pass in order. |
| Post-v1 audit | Scheduled after V10 | Read-only audit of the final v1.0 candidate. |

The latest recorded remediation evidence resolved source-reason mappings,
documented the approved `event_limit_reached` reason, and measured ingest
coverage at 85.27%. These sub-items do not complete V05 or V06. The latest
whole-tree gate review still records formatting and broad Mypy-suppression
deviations and recommends holding formal whole-repository acceptance and
public release until a fresh review is completed.

## Milestones and assignments

Run one milestone at a time. Any failed acceptance check blocks downstream
work. Do not lower thresholds, weaken tests, or infer support from an untested
environment.

### V05 — Analysis quality

**Status:** `NOT STARTED` · **Depends on:** v0.4 baseline  
**Goal:** Improve accuracy and explainability before adding substantial source
coverage.

**Scope:** `src/lacuna/analyze/`, `src/lacuna/catalog/`,
`project/tests/unit/analyze/`, `project/tests/fixtures/analyze/`.
**Report:** `reports/v0.5.md`.

**Deliverables**

- Build a compact synthetic matrix covering corroborated, contradictory,
  missing, suppressed, malformed, and indeterminate evidence.
- Preserve and extend regressions for Event IDs 104 and 1102 and Event Log
  service interruption.
- Preserve evidence references, alternatives, confidence limits, deterministic
  ordering, and report contracts.
- Add only research-supported improvements approved for this milestone.

**Acceptance:** run
`uv run pytest project/tests/unit/analyze -q` and directly affected
integration tests. Confirm clean, positive, negative, malformed, and
indeterminate scenarios. Do not add a generic risk score or claim real-world
precision/recall from synthetic fixtures.

### V06 — Evidence sources and collection

**Status:** `NOT STARTED` · **Depends on:** V05  
**Goal:** Add only sources selected through an explicit value, feasibility,
privacy, and continuity assessment.

**Scope:** `src/lacuna/ingest/`, `src/lacuna/collect.py`, `collector/`,
`project/tests/unit/ingest/`, `project/tests/fixtures/ingest/`, and
`project/tests/collector/`.
**Report:** `reports/v0.6.md`.

**Deliverables**

- Record the evidence question, collection method, privacy impact, parser
  feasibility, limits, and source priority.
- Implement bounded parsing and read-only collection only for approved scope.
- Distinguish missing, inaccessible, truncated, malformed, and empty sources.
- Add synthetic encoding, limit, malformed-input, and determinism tests.
- Maintain at least 85% ingest-package coverage with meaningful tests.
- Do not add binary parsing, bypass elevation, access credentials, modify the
  host, or collect outside the requested output directory.

**Acceptance:** run:

```text
uv run pytest project/tests/unit/ingest project/tests/collector -q
uv run pytest --cov=lacuna.ingest --cov-report=term-missing --cov-fail-under=85 project/tests/unit/ingest -q
```

Run the collector smoke test only on an authorized Windows test host; verify
synthetic bundles and hashes. Do not claim compatibility beyond tested
configurations.

### V07 — Investigation workflow and correlation

**Status:** `NOT STARTED` · **Depends on:** V06  
**Goal:** Relate existing provenance-bearing evidence without becoming a
timeline viewer or claim-verification system.

**Scope:** `src/lacuna/analyze/`; `src/lacuna/model/` only with prior contract
approval; `project/tests/unit/analyze/`,
`project/tests/fixtures/analyze/`, and affected integration tests.
**Report:** `reports/v0.7.md`.

**Deliverables:** bounded correlations for approved investigator questions;
provenance on every relationship; explicit clock offset/precision, missing
source, duplicate, and ambiguity handling; synthetic positive and
counterexample tests.

**Acceptance:** run analyzer and affected CLI tests. Every relationship must
trace to evidence; ambiguous or incomplete inputs remain indeterminate. Never
infer intent, causality, or identity from temporal proximity alone.

### V08 — Reporting and usability

**Status:** `NOT STARTED` · **Depends on:** V07  
**Goal:** Improve clarity and navigation based on investigator workflows.

**Scope:** `src/lacuna/report/`, `src/lacuna/cli_commands/`,
`project/tests/unit/report/`, `project/tests/integration/cli/`, and
`project/tests/integration/golden/`.
**Report:** `reports/v0.8.md`.

**Deliverables:** a small user-prioritized improvement set; accessible,
deterministic output; safe hostile-text handling; focused golden and regression
tests.

**Acceptance:** run:
`uv run pytest project/tests/unit/report project/tests/integration/cli project/tests/integration/golden -q`
plus affected injection/navigation tests. Check generated links and fixed-time
determinism. No JavaScript, remote assets, network dependency, or GUI.

### V09 — Compatibility, performance, reliability, maintainability

**Status:** `NOT STARTED` · **Depends on:** V08  
**Goal:** Establish bounded, repeatable evidence for v1.0 support claims.

**Scope:** affected `src/lacuna/`, `project/tests/`, `scripts/release/`,
`packaging/windows/`, and `project/docs/handbook.md`.
**Report:** `reports/v0.9.md`.

**Deliverables**

- A matrix of exact Windows builds, Python versions, privilege levels,
  locale/culture, and packaging modes; untested cells remain unknown or
  unsupported.
- Repeatable representative and upper-bound benchmarks using unchanged
  methodology.
- Focused compatibility and reliability fixes with regression tests.
- Remove broad Mypy suppressions or narrow and justify them.
- Make repository-wide Python formatting and changed-file whitespace checks
  pass.
- Make only structure changes supported by a concrete ownership, navigation,
  packaging, or contributor-workflow problem; record compatibility impact and
  rollback boundary.

**Acceptance:** run affected packaging/performance tests, repository-wide
quality checks, and relevant platform smoke tests. Record exact measurements
and skips; fix failures before completion. Do not perform the post-v1 audit
here.

### V10 — Stable release candidate

**Status:** `NOT STARTED` · **Depends on:** V09  
**Goal:** Prepare `1.0.0` as a release candidate with explicit compatibility,
support, security-response, and distribution policies.

**Scope:** `pyproject.toml`, `uv.lock`, `README.md`, `CHANGELOG.md`,
`SECURITY.md`, `project/docs/`, `packaging/windows/`, `scripts/release/`,
`project/tests/packaging/`, and `reports/v1.0-release-candidate.md`.

**Deliverables:** support matrix based on V09 evidence; version consistency;
clean build inputs; artifact inventory and checksums; explicit signing and
reproducibility decisions; fresh-environment install and CLI smoke tests;
user guidance; candidate evidence report.

**Candidate gate commands**

```text
uv sync --dev
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
uv run mypy src
uv lock --check --offline
uv build --offline
uv run lacuna version
uv run lacuna verify project/tests/fixtures/bundles/clean_minimal
```

Also run required security, golden, determinism, performance, packaging, and
platform checks. Record all skips. A candidate is not permission to tag,
publish, sign, or deploy.

### Post-v1 independent audit

**Status:** scheduled after the V10 candidate gate · **Role:** read-only
independent verifier · **Report:** `reports/v1.0-final-audit.md`.

Review the exact final source revision, product contracts, ingestion,
provenance, analysis, CLI/report behavior, collector safety, resource bounds,
packaging, documentation, and release evidence. Re-run the full suite and
necessary security, determinism, performance, packaging, and documentation
checks once. Write `reports/v1.0-final-audit.md`, including the exact revision,
commands/results/skips, severity-ranked findings, and residual risks. Stop
after the report and await owner direction.

## Cumulative backlog

### Completed through v0.4 and remediation

- Initial v0.1 package, bundle verifier, seven parsers, analysis, reports, CLI,
  read-only collector, security tests, and release documentation.
- B-01 through B-07 are reported fixed or delivered; B-08 remains partially
  evidenced because Windows 10 and non-English Windows UI are unverified.
- Phase 1 was accepted with documented deviations after explicit owner
  waivers; the waived environments were not tested.
- v0.2 exact-source-byte verification and structured collection-error
  classification; v0.3 reporting navigation and final acceptance; v0.4
  Windows distribution and scoped security review.
- SEC-01/02/03, ROB-01, ANA-01/02, and VAL-01 are reported resolved in the
  remediation evidence. Ingest measured 764/896 statements (85.27%).
- The remediation-specific independent review accepted its scoped changes
  with documented deviations; this is not whole-tree acceptance.

### Open at this snapshot

- Complete V05–V10 in order; each milestone remains `NOT STARTED`.
- Decide whether Windows 10 and non-English Windows UI will be tested or
  excluded from the support policy. The Phase 1 waiver does not establish
  compatibility.
- Run the three symlink/reparse tests skipped under the recorded Windows
  token on a suitable runner.
- Resolve the repository-wide formatting deviation (20 files) and five
  file-wide Mypy suppressions; keep whitespace checks clean.
- Obtain a fresh full-tree acceptance review before formal repository
  acceptance or any public release.
- Decide signing and executable reproducibility requirements at V10. The
  current development artifact is unsigned and a second clean executable build
  was not established.
- Obtain explicit owner authorization before public release, publication,
  signing, or deployment.
- Run the independent post-v1 audit only after the V10 candidate gate.

### Deferred and not currently committed

Older ideas not scheduled by this roadmap include zip bundles, diff mode,
custom expectation catalogs, automatic redaction profiles, binary EVTX and
registry-hive parsing, additional artifact families, a GUI/timeline explorer,
multi-host/fleet workflows, Linux/macOS collectors, claim-verification
adapters, and LLM assistance. They require a deliberate roadmap change before
implementation. Live response, host remediation, network services, and cloud
APIs remain outside Lacuna's offline, read-only scope.

## Execution and evidence rules

1. The supervisor selects one milestone and updates this file's status.
2. Before work, capture branch, `HEAD`, and full Git status; preserve all
   existing staged, unstaged, untracked, and ignored work.
3. Use synthetic evidence only. Do not collect from a real host or include
   private evidence in the repository.
4. Run focused acceptance checks and directly affected integration tests.
   Record exact commands, outputs, skips, and environment.
5. A software failure blocks progress; fix and rerun it. An environmental
   skip remains a skip and does not prove support.
6. Use `reports/TEMPLATE.md` for milestone reports. Do not commit, push, tag,
   publish, sign, or deploy without separate explicit authorization.

## Maintenance principles and research

Keep the product an offline evidence-trust layer. Preserve provenance and
distinguish collection, source trust, detection, and claim verification. Use
bounded reads, deterministic ordering, synthetic fixtures, locked
dependencies, and explicit support matrices. Make structural changes only to
solve demonstrated maintenance problems.

The roadmap's maintenance practices are informed by NIST SP 800-86, NIST
SP 800-218, NIST SP 800-61 Rev. 3, CISA event-logging guidance, CASE, and
maintainer guidance from Hayabusa and Velociraptor. These references inform
design priorities; they do not certify Lacuna or prove conformance.
