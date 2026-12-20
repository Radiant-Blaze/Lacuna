# Lacuna Roadmap

**Canonical plan and gate board**  
**Baseline:** `1.0.0` release candidate
**Status snapshot:** 2026-12-20  
**Release status:** not publicly released

This file combines milestone order, current status, task scopes, acceptance
evidence, and the cumulative backlog. It replaces the former roadmap,
supervisor board, and per-milestone assignment pages. The [handbook](./handbook.md)
contains product and implementation contracts plus the historical chronology.

## Current status

Implementation, validation, and formal acceptance are separate. An accepted
status is recorded only where the maintainer's roadmap disposition says so;
test results by themselves do not establish acceptance.

| Area | Implementation | Validation evidence | Formal disposition |
|---|---|---|---|
| Phase 1 | Delivered | Windows 11 elevated/standard-user collection and per-user `fr-FR` culture were recorded. Windows 10 and non-English Windows UI were waived, not tested. | `ACCEPTED WITH DOCUMENTED DEVIATIONS` |
| v0.2 | Delivered | Exact bounded source bytes and structured collector error classification were recorded. | `DONE_WITH_DEVIATIONS` |
| v0.3 | Delivered | Report navigation and deterministic output were delivered; benchmark variance is documented. | `ACCEPTED WITH DOCUMENTED DEVIATIONS` |
| v0.4 | Delivered | Windows x64 package tested on Windows 11. Unsigned distribution and executable reproducibility limits remain. | `ACCEPTED WITH DOCUMENTED DEVIATIONS` |
| Repository refactor | Remediation and current structural reorganization are implemented | At the refactor review, the full normal-token suite recorded 247 passed/3 symlink skips. Later, after R1 provenance changes, the normal-token full suite recorded 250 passed/3 skips; the three skipped symlink tests then passed in a separate elevated targeted run (3 passed in 0.68s; the full suite was not rerun elevated). These results do not replace independent whole-tree review. | Pending; no repository-wide acceptance is implied |
| V05 | Six-state synthetic evidence matrix and Event Log regressions delivered | Historical record: 49 analyzer tests on host and Sandbox, two golden integration tests, and 198 full-suite passes with 3 symlink skips. See [V05 evidence](history/v0.5.md). | `ACCEPTED WITH DOCUMENTED DEVIATIONS` (maintainer disposition) |
| V06 | Task Scheduler collection and bounded parsing implemented | Offline/mock validation is recorded; live collection was not run. The owner later resolved the live-validation item without adding live test evidence. See [V06 resolution](history/V06-live-collector-validation.md). | `ACCEPTED WITH DOCUMENTED DEVIATIONS` (maintainer disposition) |
| V07 | Bounded Task Scheduler/process correlation and collection-state handling delivered | Historical record: 68 affected tests and a 232-test host suite. Clock precision and live host coverage remain limited. See [V07 evidence](history/v0.7.md). | `ACCEPTED WITH DOCUMENTED DEVIATIONS` (maintainer disposition) |
| V08 | Markdown contents and HTML finding navigation delivered | Historical record: 28 acceptance tests, 14 injection/navigation tests, and 3 environmental symlink/reparse skips. See [V08 evidence](history/v0.8.md). | `ACCEPTED WITH DOCUMENTED DEVIATIONS` (maintainer disposition) |
| V09 | Compatibility, performance, reliability, and bootstrap work delivered | Host and historical Sandbox evidence is recorded; Windows 10 host, non-English guest UI, elevated collection, and other untested cells remain unknown. See [V09 evidence](history/v0.9.md). | `ACCEPTED WITH DOCUMENTED DEVIATIONS` (maintainer disposition) |
| V10 | Version 1.0.0 candidate and standalone Windows distribution implemented | Candidate report records 244 passed/3 skipped. Later release validation records 247 passed/3 skipped and Windows 11 x64 executable checks. These are different runs. See [V10 report](history/v1.0-release-candidate.md) and [portable validation](user/windows-portable.md). | `ACCEPTED WITH DOCUMENTED DEVIATIONS` (maintainer disposition) |
| Post-v1 audit | Read-only audit completed for revision `17eeb8f574e4` | The audit report documents that revision and its checks. It does not cover later release commits or this repository reorganization. See [audit report](history/v1.0-final-audit.md). | Audit report complete for its stated revision; not a current-tree acceptance |
| R1 remediation | Provenance metadata v2, clean-source official-build guard, and signing-policy proposal implemented; original committed release metadata remains unchanged | Full normal-token suite: 250 passed/3 environment skips; the three skipped symlink tests later passed in a separate elevated targeted run (3 passed in 0.68s). The full suite was not rerun elevated. Ruff, format, Mypy, offline wheel/sdist, repeated clean PyInstaller builds, release verifiers, and checksums passed. Concurrent replacement remains untested, and the historical release's exact dirty source tree remains unreconstructable. See [R1 remediation report](history/r1-remediation-report.md). | `ACCEPTED WITH DOCUMENTED SECURITY DEVIATIONS` (maintainer decision, 2026-12-20); signing-policy approval remains separate and pending |

The maintainer's R1 acceptance makes separate next-milestone planning eligible.
It does not authorize implementation or change the existing V10 entry below;
any further V10 work requires separate scope and authorization. The accepted
R1 deviations remain part of future planning.

The latest recorded remediation evidence resolved source-reason mappings,
documented the approved `event_limit_reached` reason, and measured ingest
coverage at 85.27%. These historical sub-items do not change the accepted
V05/V06 dispositions. A follow-up
working-tree validation on Windows 11 on 2026-12-01 recorded 186 passed and 3
environmental symlink skips; `ruff check`, `ruff format --check`,
`mypy src --no-incremental`, and
`git -c core.whitespace=cr-at-eol diff --check` passed. The five
file-wide Mypy suppressions were removed and their underlying type errors
fixed. This is validation evidence, not an independent whole-tree acceptance;
the fresh review remains open.

## Milestones and assignments

Run one milestone at a time. Any failed acceptance check blocks downstream
work. Do not lower thresholds, weaken tests, or infer support from an untested
environment.

### V05 — Analysis quality

**Status:** `ACCEPTED WITH DOCUMENTED DEVIATIONS` · **Depends on:** v0.4 baseline

**Goal:** Improve accuracy and explainability before adding substantial source
coverage.

**Scope:** `src/lacuna/analyze/`, `src/lacuna/catalog/`,
`project/tests/unit/analyze/`, `project/tests/fixtures/analyze/`.
**Report:** `project/docs/history/v0.5.md`.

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

**Status:** `ACCEPTED WITH DOCUMENTED DEVIATIONS` · **Depends on:** V05  
**Goal:** Add only sources selected through an explicit value, feasibility,
privacy, and continuity assessment.

**Scope:** `src/lacuna/ingest/`, `src/lacuna/collect.py`, `collector/`,
`project/tests/unit/ingest/`, `project/tests/fixtures/ingest/`, and
`project/tests/collector/`.
**Report:** `project/docs/history/v0.6.md`.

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

**Status:** `ACCEPTED WITH DOCUMENTED DEVIATIONS` · **Depends on:** V06
**Goal:** Relate existing provenance-bearing evidence without becoming a
timeline viewer or claim-verification system.

**Scope:** `src/lacuna/analyze/`; `src/lacuna/model/` only with prior contract
approval; `project/tests/unit/analyze/`,
`project/tests/fixtures/analyze/`, and affected integration tests.
**Report:** `project/docs/history/v0.7.md`.

**Deliverables:** bounded correlations for approved investigator questions;
provenance on every relationship; explicit clock offset/precision, missing
source, duplicate, and ambiguity handling; synthetic positive and
counterexample tests.

**Acceptance:** run analyzer and affected CLI tests. Every relationship must
trace to evidence; ambiguous or incomplete inputs remain indeterminate. Never
infer intent, causality, or identity from temporal proximity alone.

### V08 — Reporting and usability

**Status:** `ACCEPTED WITH DOCUMENTED DEVIATIONS` · **Depends on:** V07
**Goal:** Improve clarity and navigation based on investigator workflows.

**Scope:** `src/lacuna/report/`, `src/lacuna/cli_commands/`,
`project/tests/unit/report/`, `project/tests/integration/cli/`, and
`project/tests/integration/golden/`.
**Report:** `project/docs/history/v0.8.md`.

**Deliverables:** a small user-prioritized improvement set; accessible,
deterministic output; safe hostile-text handling; focused golden and regression
tests.

**Acceptance:** run:
`uv run pytest project/tests/unit/report project/tests/integration/cli project/tests/integration/golden -q`
plus affected injection/navigation tests. Check generated links and fixed-time
determinism. No JavaScript, remote assets, network dependency, or GUI.

### V09 — Compatibility, performance, reliability, maintainability

**Status:** `ACCEPTED WITH DOCUMENTED DEVIATIONS` · **Depends on:** V08
**Goal:** Establish bounded, repeatable evidence for v1.0 support claims.

**Scope:** affected `src/lacuna/`, `project/tests/`, `scripts/release/`,
`packaging/windows/`, and `project/docs/handbook.md`.
**Report:** `project/docs/history/v0.9.md`.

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

**Status:** `ACCEPTED WITH DOCUMENTED DEVIATIONS` · **Depends on:** V09
**Goal:** Prepare `1.0.0` as a release candidate with explicit compatibility,
support, security-response, and distribution policies.

**Scope:** `pyproject.toml`, `uv.lock`, `README.md`, `CHANGELOG.md`,
`SECURITY.md`, `project/docs/`, `packaging/windows/`, `scripts/release/`,
`project/tests/packaging/`, and `project/docs/history/v1.0-release-candidate.md`.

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
uv run mypy src Lacuna
uv lock --check --offline
uv build --offline
uv run lacuna version
uv run lacuna verify project/tests/fixtures/bundles/clean_minimal
```

Also run required security, golden, determinism, performance, packaging, and
platform checks. Record all skips. A candidate is not permission to tag,
publish, sign, or deploy.

### Post-v1 independent audit

**Status:** completed for revision `17eeb8f574e4` · **Role:** read-only
independent verifier · **Report:** `history/v1.0-final-audit.md`.

The report's scope and checks apply to its stated revision. Subsequent release
packaging commits and this repository reorganization are outside that audit;
the report is not evidence of validation for those later changes.

## Cumulative backlog

### Completed through v0.4 and remediation

- Initial v0.1 package, bundle verifier, seven parsers, analysis, reports, CLI,
  read-only collector, security tests, and release documentation.
- B-01 through B-07 are reported fixed or delivered; B-08 remains partially
  evidenced because non-English Windows UI is unverified. Windows 10 is
  excluded from supported configurations.
- Phase 1 was accepted with documented deviations after explicit owner
  waivers; the waived environments were not tested.
- v0.2 exact-source-byte verification and structured collection-error
  classification; v0.3 reporting navigation and final acceptance; v0.4
  Windows distribution and scoped security review.
- SEC-01/02/03, ROB-01, ANA-01/02, and VAL-01 are reported resolved in the
  remediation evidence. Ingest measured 764/896 statements (85.27%).
- The remediation-specific independent review accepted its scoped changes
  with documented deviations; this is not whole-tree acceptance.
- V05 analysis quality was accepted with documented deviations: analyzer and
  golden-report checks passed, the full host suite recorded 198 passed and 3
  environmental symlink skips, and the analyzer suite passed in Windows
  Sandbox. See `project/docs/history/v0.5.md`.

### Remaining owner decisions

- Windows 10 testing is removed from remaining work; Windows 10 is excluded
  from supported configurations. Non-English Windows UI remains unverified
  and should be excluded unless separately tested.
- Assess and, if needed, test concurrent filesystem path replacement; the
  three static symlink/reparse tests passed under an elevated token. See the
  [R1 remediation report](history/r1-remediation-report.md).
- Obtain a fresh full-tree acceptance review before formal repository
  acceptance or any public release.
- Decide whether signing is required and whether to retain the existing
  unsigned reference release. Two clean builds were byte-identical on one
  Windows 11 toolchain, but cross-environment reproducibility and exact source
  provenance of the existing release remain unestablished. See the [release
  security proposal](user/release-security.md) and [R1 remediation
  report](history/r1-remediation-report.md).
- Obtain explicit owner authorization before public release, publication,
  signing, or deployment.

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
6. Use `project/docs/development/report-template.md` for milestone reports. Do not commit, push, tag,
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
