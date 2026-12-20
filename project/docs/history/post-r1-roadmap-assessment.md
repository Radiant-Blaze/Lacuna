# Lacuna post-R1 roadmap assessment

**Assessment date:** 2026-12-20  
**Branch:** `main`  
**HEAD:** `ff054e1af18495491ed59bbbdd2ae1aa492e0b2f`  
**Worktree:** no staged or modified tracked files; the pre-existing untracked
`project/docs/history/r1-final-disposition-review.md` is preserved.  
**Purpose:** planning and inspection only; no implementation or milestone
acceptance action is authorized by this report.

## 1. Executive summary

The current roadmap records V10 as **`ACCEPTED WITH DOCUMENTED DEVIATIONS`**
and R1 as **`ACCEPTED WITH DOCUMENTED SECURITY DEVIATIONS`**. These are
separate milestones: V10 delivered the 1.0.0 candidate and Windows
distribution; R1 later remediated provenance tooling, investigated the
release, and recorded security and provenance deviations. The final R1
disposition is a maintainer decision recorded by commit
`ff054e1af18495491ed59bbbdd2ae1aa492e0b2f`.

The roadmap does not define another authorized implementation milestone after
V10/R1. Its remaining owner decisions include whether to investigate and
address concurrent filesystem replacement, whether signing is required, and
whether the existing unsigned release remains the reference. The best next
step is therefore a **new, narrowly scoped security and evidence-access
hardening milestone**, subject to maintainer authorization. It should first
establish the race threat model and deterministic regression evidence, then
implement a handle-based mitigation only if the supported Windows/Python
surface permits one without breaking bundle semantics. This report does not
start that work or assign it a V11 identifier.

## 2. Verified repository baseline

The branch is `main` at `ff054e1af18495491ed59bbbdd2ae1aa492e0b2f`, commit
`docs: record formal R1 acceptance`. The worktree has no staged or modified
tracked files. The only non-ignored untracked path is the expected
`project/docs/history/r1-final-disposition-review.md`; it was left untouched.
The latest commits include the R1 elevated-security evidence and formal R1
acceptance documentation. This assessment did not stage or commit anything.

The governing references are the [handbook](../handbook.md),
[roadmap](../roadmap.md), [architecture overview](../architecture/README.md),
[development guide](../development/README.md), [release security proposal](../user/release-security.md),
the [R1 remediation report](./r1-remediation-report.md), and the
[R1 final disposition review](./r1-final-disposition-review.md). The latter
remains an untracked historical review supplied by the maintainer; it was
read for this assessment but not edited or added to the index.

No full test or build suite was rerun for this planning task. Validation
figures below are historical evidence from the linked reports, not new test
results.

## 3. Milestone history: foundation through V10

Older project records use “Foundation/v0.1”, “Phase 1”, and `v0.x` labels;
the repository does not consistently call those V01–V04. The table follows
the canonical names and roadmap dispositions rather than inventing a new
number mapping. “Formal disposition” reflects the current roadmap where it
records a later maintainer decision. Earlier reports are retained as
time-specific evidence and can say “pending” because they predate that later
decision.

| Milestone | Original objective and delivered implementation | Recorded validation | Current formal disposition | Deviations and remaining work | Evidence |
|---|---|---|---|---|---|
| Foundation / v0.1 | Deliver the narrow offline Windows-bundle analyzer: bundle verification, seven text/export parsers, analysis and expectations, JSON/Markdown/HTML reporting, CLI, read-only PowerShell collector, security controls, and documentation. | Initial independent review recorded three medium findings later fixed and rechecked, plus a direct-analyzer defect fixed; final review verdict `PASS`. | No separate V01 disposition is identified in the current roadmap. Phase 1 closure is explicitly accepted with deviations; do not infer a separate v0.1 acceptance from the review PASS. | Historical v0.1 scope remains intentionally narrow; unsupported binary formats, signatures, zip bundles, GUI, live response, and claim verification remain outside scope. | Handbook history, [Phase 1 closure](./phase1-closure.md), and consolidated v0.1 review material referenced in the handbook. |
| Phase 1 / v0.1.1 continuation | Validate collection and ingestion completeness; add deterministic bounded event retention, truncation metadata, exact source-byte checks, and structured collector error classification. | Windows 11 elevated and standard-user collection plus `fr-FR` regional culture were recorded; early suite 160 passed/2 skipped, offline lock/build and benchmark evidence. | `ACCEPTED WITH DOCUMENTED DEVIATIONS`. | Windows 10 live validation and non-English Windows UI were waived, not run. The Windows 10 host remains outside supported configurations; non-English UI remains unverified. | [Phase 1 closure](./phase1-closure.md), handbook historical section, and roadmap. |
| v0.2 | Harden exact bounded source-byte verification and distinguish access/privilege, missing-channel, and unrelated collector errors. | Historical full suite: 160 passed/2 skipped; synthetic performance workload was explicitly limited. | Roadmap says `DONE_WITH_DEVIATIONS`; this is not the same explicit accepted wording used for later rows. No separate formal maintainer acceptance was found in the authoritative current status. | Preserve the bounded-buffer integrity contract; no claim for arbitrary bundle sizes. The R1 race review identifies a residual check/open race distinct from the content-hash protection. | Handbook v0.2 history and current roadmap. Original detailed v0.2 reports are described as consolidated historical records and are not in the current tracked docs inventory. |
| v0.3 | Improve report navigation with HTML contents, evidence-to-source links, expectation/coverage links, and Markdown finding-instance IDs. | Final acceptance audit recorded 166 passed/2 skipped; three 100k-event timings and security/CSP/determinism checks. | `ACCEPTED WITH DOCUMENTED DEVIATIONS`. | Benchmark timing varied; Bidi display-order controls remain an acknowledged display limitation. Windows 10 and non-English UI remained unvalidated. | Handbook v0.3 history and current roadmap. Original detailed v0.3 reports are referenced as consolidated material, not current standalone files. |
| v0.4 / Phase 4 | Deliver offline Windows x64 PyInstaller distribution, manifest/checksums, deterministic ZIP creation, PowerShell verification, packaging tests, and investigator guidance. | Windows 11 x64 package checks, executable version/help, synthetic verification, Unicode/spaced paths, reports, and offline build. Phase report records 174 passed/3 skipped; later release validations have their own different counts. | `ACCEPTED WITH DOCUMENTED DEVIATIONS`. | Unsigned package, historical executable reproducibility not established at that time, privilege-dependent symlink skips, Windows 10 and non-English UI unverified. | [Phase 4 report](./v0.4-phase4.md), [Windows validation](./v0.4-windows-validation.md), [packaging security review](./v0.4-packaging-security-review.md), [reproducibility report](./v0.4-release-reproducibility.md). |
| V05 | Improve analysis quality and explainability with six synthetic evidence states and Event Log interruption regressions. | 49 analyzer tests and 2 golden integration tests; full suite 198 passed/3 skipped; analyzer suite also passed in the historical Sandbox run. | `ACCEPTED WITH DOCUMENTED DEVIATIONS` in current roadmap. | Synthetic data does not establish real-world precision/recall. The original symlink skips were later covered by R1's separate elevated run. | [V05 report](./v0.5.md), current roadmap. |
| V06 | Add Task Scheduler Operational collection through bounded EVTX XML path, plus source-state and collector error distinctions. | Historical focused suite 53 passed; ingest coverage 85.49%; full suite 206 passed/3 skipped; later offline acceptance package 216 passed/3 skipped with mock/dry-run validation. | `ACCEPTED WITH DOCUMENTED DEVIATIONS` in current roadmap. Owner resolved the live-validation item, but no live collection evidence was added. | Actual Task Scheduler live collection, live failure behavior, and live manifest/hash behavior remain unobserved. Current collector ancillary scope exceeds a Task Scheduler-only event selection; live test requires separate scope/authorization. | [V06 report](./v0.6.md), [acceptance package](./V06-acceptance-package.md), [owner resolution](./V06-live-collector-validation.md). |
| V07 | Add bounded Task Scheduler-to-process correlation with evidence provenance and explicit ambiguity/clock limits. | 68 affected tests; full suite 232 passed/3 skipped; quality checks passed as recorded. | `ACCEPTED WITH DOCUMENTED DEVIATIONS` in current roadmap and V07 report. | Correlation uses basename/time proximity and does not infer intent, causality, identity, or compromise; clock precision and live-host coverage remain limited. | [V07 report](./v0.7.md), current roadmap. |
| V08 | Improve Markdown and HTML report navigation while preserving safe hostile-text handling and deterministic output. | 28 report/CLI/golden tests, 14 injection/navigation tests, full suite 232 passed/3 skipped. | `ACCEPTED WITH DOCUMENTED DEVIATIONS` in current roadmap. | Heading-slug link behavior depends on consumers; historical symlink tests were skipped under the ordinary token, later covered by R1's targeted elevated run. | [V08 report](./v0.8.md), current roadmap. |
| V09 | Establish compatibility, performance, reliability, and maintainability evidence, including resilient Windows Sandbox bootstrap. | Host and historical guest runs; 100k-event isolated run 4.55 seconds with stated memory/RSS; full suite 232 passed/3 skipped; benchmark under concurrent contention failed the unchanged time threshold and was not treated as pass. | `ACCEPTED WITH DOCUMENTED DEVIATIONS` in current roadmap. | Windows 10 host, elevated collection, non-English UI, and other matrix cells remain unknown. Sandbox guest Windows 10 is not Windows 10 host compatibility evidence. Timing varies under contention. | [V09 report](./v0.9.md), current roadmap. |
| V10 | Prepare version 1.0.0 release candidate, support/security/distribution policies, offline package builds, and standalone Windows distribution. | Candidate report: 244 passed/3 skipped, static quality, offline source/wheel build and CLI fixture verification. Later release evidence: 247 passed/3 skipped and Windows 11 x64 executable checks. The canonical `release/` package was subsequently validated; do not merge separate run counts. | `ACCEPTED WITH DOCUMENTED DEVIATIONS` in current roadmap. | Unsigned reference release; Windows 10 host and non-English UI unverified/excluded or unknown per support text; historical release source tree is dirty and not exactly reconstructable. Later R1 evidence adds same-runner repeated build matching, not cross-environment reproducibility. | [V10 candidate report](./v1.0-release-candidate.md), [portable guide](../user/windows-portable.md), current roadmap, [R1 remediation](./r1-remediation-report.md). |

### Chronology and status interpretation

The V05, V06, V08, V09 and V10 reports preserve implementation-time status
and often state that formal acceptance was pending. The current roadmap is a
later status snapshot and records maintainer dispositions for those rows.
Those historical report statements should not be edited to match later
status. Similarly, V06's owner resolution closes the request for live
validation as a gate item; it does not retroactively create live collection
evidence. R1 acceptance is later still and is separate from V10 acceptance.

## 4. Current architecture and capabilities

### Application lifecycle and boundaries

The documented single application entry is `Lacuna.cli:main`, reached by the
installed `lacuna` console command and `python -m Lacuna`. `Lacuna/` owns CLI
argument parsing, dispatch, and application workflows. It calls reusable
logic in `src/lacuna/`; the core does not import the application layer. The
Windows launcher/packaging path targets the same application package. The
architecture note describes this boundary; this planning task did not rerun
imports or the executable.

Core responsibilities are divided by actual product domain: `model/` for
bundles and domain types; `ingest/` for bounded source parsing; `analyze/` and
`catalog/` for evidence facts, expectations, findings, trust, and coverage;
`report/` for JSON, Markdown, and self-contained HTML; `security/` and `util/`
for path and deterministic primitives; and collection integration for the
PowerShell script under `collector/`. `project/tests/` is the sole test tree,
with unit, integration, packaging, security, collector, performance, and
synthetic fixture areas.

### Product capability assessment

- **Evidence ingestion and integrity — implemented, bounded, and regression
  tested.** Supported text/export forms include EVTX XML, audit policy CSV,
  channel state and host snapshot JSON, Prefetch file-listing metadata,
  targeted registry text, and normalized JSONL. Manifest checks include
  source identity, size and SHA-256. Bundle directories are supported; ZIP,
  binary EVTX, and registry hive parsing are explicitly unsupported.
- **Trust and coverage — implemented.** Source trust is separate from
  capability coverage. Missing, malformed, partial, inaccessible, and
  truncated evidence are not converted into clean conclusions. Reports cite
  evidence and expose uncertainty.
- **Windows collection — implemented with a scope boundary.** The
  PowerShell collector is read-only and writes inside the requested output
  folder; it gathers bounded event exports and selected host metadata. It is
  not live response or remediation. V06's owner-resolved live-validation item
  has no live run attached, so operation on real hosts is not independently
  demonstrated by the cited V06 report.
- **Correlation and analysis — implemented.** Bounded evidence correlations
  and explainable finding rules exist. They do not establish user intent,
  identity, causality, compromise, or claim truth from proximity alone.
- **Reporting and CLI — implemented.** JSON/Markdown/HTML output, navigation,
  finding explanation/catalog commands, verify/analyze/collect workflows,
  deterministic fixed-time output, and established CLI exit behavior are
  documented and tested historically.
- **Windows packaging and install — implemented.** The committed one-folder
  Windows x64 application includes its runtime, launcher, installer and
  uninstaller, release manifest, checksums, and verifier. Recorded Windows 11
  validation covers use outside the repository and paths with spaces. No
  Sandbox testing is part of this assessment.
- **Provenance — improved for future builds, incomplete for the reference
  release.** R1 added schema v2 source/build input inventory and a clean-source
  official build guard. Existing release metadata is schema v1 and records an
  old revision plus dirty source state without the dirty source snapshot.
  Exact historical source provenance is not recoverable from retained
  evidence.
- **Security boundary — appropriately narrow, with an open filesystem race
  question.** Static symlink/reparse defenses and three targeted tests passed
  under an Administrator token (3 passed in 0.68s). The full suite remains
  250 passed/3 skipped under a normal token; it was not rerun elevated. The
  check-then-open interval is not atomic, and outside-read behavior under
  concurrent replacement remains unverified.
- **Maintenance and documentation — substantial baseline.** Project
  instructions distinguish implementation, validation, and disposition;
  there is one canonical handbook and roadmap, architecture/development/user
  guidance, and history reports. Some old milestone reports are consolidated
  into the handbook and not present as standalone files, which makes report
  references less directly navigable than current report links.

## 5. Outstanding deviations and technical debt

| Issue | Classification | Evidence and status | Recommendation |
|---|---|---|---|
| Concurrent filesystem replacement between path validation and later open | Security-critical investigation; potential reliability/integrity issue | R1 review says validation and path-based open are separate. Content is bounded and hash-checked before parsing, and static symlink/reparse tests pass, but a concurrent replacement may cause an outside read before hash rejection. No exploit or targeted race test is recorded. | Prioritize investigation and race-focused synthetic tests. If feasible, use handle-relative/no-follow opens and verify identity on the opened handle. If not feasible within supported Windows/Python APIs, document a precise threat boundary and keep the limitation explicit. Do not claim safety before evidence. |
| Historical schema-v1 release provenance | Release-critical for attribution, not a current runtime defect | Manifest records source revision `17eeb8f574e4` and `source_tree_dirty: true`; embedded collector differs from that commit. Exact dirty changes cannot be reconstructed. | Preserve the historical artifact and limitation. Do not rewrite metadata. Any replacement release requires explicit maintainer choice and schema-v2 clean-source evidence. |
| Cross-environment reproducibility | Release assurance/reliability | Two clean builds produced identical executable and ZIP on the same Windows 11 runner with recorded toolchain and normalized ZIP behavior. No independent environment comparison exists. | Treat same-runner repeatability as evidence, not a reproducibility guarantee. Consider a second controlled runner only if it materially supports future distribution assurance. |
| Release signing policy approval | Release/security governance | `release-security.md` remains a proposal. Current release is unsigned; checksums prove integrity only when digest channel is trusted. | Maintainer decision required: approve a signing policy, explicitly defer signing, and decide whether the current unsigned release remains the reference. No key or certificate work should precede that decision. |
| Windows 10 host and non-English Windows UI evidence | Compatibility | Windows 10 host validation was waived/excluded; non-English UI was not tested. V09 Sandbox guest evidence on Windows 10 does not establish host support. A `fr-FR` regional-culture run is not a non-English UI run. | Keep Windows 10 out of supported configurations. Keep non-English UI unknown/excluded unless the maintainer authorizes a defined test matrix. |
| V06 live collector evidence | Reliability / scope governance | Owner resolved the pending gate item without a live run. Offline/mock checks pass historically, while collector output includes ancillary sources beyond Task Scheduler event selection. | Do not collect live evidence by default. If live validation is wanted, first authorize a narrow output scope and synthetic/disposable environment, then test manifest/hash and repeatability. |
| Performance variance | Reliability | V09 records an isolated 100k-event run under the unchanged threshold and a 29.90-second contended run that failed it. | Keep the isolated result and contention deviation separate. Investigate only if representative workloads or the intended operating environment make the variance actionable. |
| Historical reports and current status phrasing | Documentation | Reports preserve time-specific “pending” states while roadmap records later accepted dispositions. Some earlier v0.1–v0.3 detail is consolidated in the handbook rather than present as report files. | Keep chronology explicit and avoid retroactively rewriting historical evidence. For future reports, link to current disposition rows and label historical snapshots by date. |

The prior R1 acceptance explicitly accepted its documented security deviations;
that decision is not evidence that the filesystem race, source provenance,
or signing issue has been fixed. Likewise, acceptance of V10 does not make
Windows 10 or non-English UI supported.

Two status/documentation points deserve deliberate interpretation. First,
V10's candidate report says formal acceptance was still pending because it
records the earlier candidate gate; the later current roadmap row records the
subsequent maintainer acceptance. This is chronological evidence, not a reason
to alter either record. Second, `user/windows-portable.md` says cross-build
byte reproducibility is not established. That remains accurate for
cross-environment reproducibility, but does not mention the later two matching
builds on one Windows runner; the handbook and release-security proposal now
state that narrower evidence explicitly. This is a wording gap, not evidence
that the build was reproduced across environments.

Outside V01–V10, the repository-refactor row is implemented but still
explicitly pending repository-wide acceptance. The post-refactor baseline and
R1 acceptance are scoped evidence; neither silently changes that row's
disposition.

## 6. Recommended next milestone (proposal only)

**Working title:** Filesystem evidence-access race assessment and hardening  
**Identifier:** none proposed; maintainer should assign one if authorizing it.

### Objective

Determine and reduce, or precisely bound, the risk that a bundle path changes
between containment/reparse validation and the later file open. Preserve
manifest verification semantics and prevent an attacker-controlled bundle
from causing evidence reads outside the approved bundle root during
concurrent mutation, where the platform permits a reliable control.

### Motivation

This is the most consequential unresolved product-level issue because Lacuna
is an evidence-trust layer. Existing content hashing can reject substituted
bytes before they are parsed, but it does not establish that no unintended
outside file read occurred. Static symlink tests and existing replacement,
size-change, and removal regressions do not cover the time-of-check/time-of-use
window. The issue is not a demonstrated exploit; the proposed milestone is
to establish evidence and a defensible control.

### In scope

- Trace every bundle source validation/open path and report/output path write
  path relevant to the bundle trust boundary.
- Define the adversary model and permitted filesystem semantics for supported
  Windows and non-Windows analysis environments.
- Add deterministic synthetic concurrency/replacement tests with canary files
  outside the bundle, including file symlink/reparse cases where available.
- Evaluate handle-based or equivalent no-follow/identity-checked opening on
  each supported platform; explicitly report unsupported APIs or privilege
  requirements.
- Implement only a justified, bounded mitigation that preserves public bundle
  schema, source IDs, CLI behavior, and deterministic parse contracts, unless
  the maintainer separately approves a contract change.
- Document the residual race boundary and evidence-based result.

### Out of scope

- A general filesystem sandbox, EDR, live response, or real-host evidence
  collection.
- Windows Sandbox or a new Windows support claim.
- Release signing, certificate procurement, or replacing the canonical
  release.
- V10 reimplementation, new artifact families, broad parser changes, or
  unrelated architecture refactoring.
- Claiming a race is impossible based only on static symlink tests.

### Dependencies and blockers

- Maintainer authorization of the milestone and its threat model.
- Agreement on whether Windows and Linux/macOS analyzer environments are all
  in scope (the handbook documents Windows and Linux analysis, while the
  release is Windows x64).
- For privilege-dependent tests, an appropriately configured Windows runner
  or an explicitly documented environmental limitation. Do not silently
  change system security settings.
- API feasibility review before choosing handle-based implementation details.

### Proposed acceptance criteria

1. Every source open in the ingestion path is traced from validated manifest
   path through the actual opened handle or descriptor; all relevant code
   paths are accounted for.
2. Tests use synthetic bundle and outside-canary files only and deterministically
   exercise replacement attempts at the validation/open boundary. Tests
   assert both the resulting verification outcome and that forbidden
   outside-canary contents are not consumed, where the OS exposes a reliable
   observable.
3. Existing symlink/reparse tests, bundle integrity tests, source-state
   behavior, parser limits, CLI verification/analysis tests, and full quality
   checks pass. Platform-specific skips are reported as skips, not passes.
4. No source bytes are parsed unless their opened-handle identity and bounded
   content integrity satisfy the defined policy; if handle identity cannot be
   established, the implementation fails closed or the exact limitation is
   explicitly documented and accepted by the maintainer.
5. Public schemas, finding IDs, CLI contracts, collector behavior, and release
   artifacts remain unchanged unless separately authorized.
6. A report records exact commands, platforms, token privileges, results,
   skips, and residual limitations. The roadmap separates implementation,
   validation, security verification, and formal disposition.

These are planning criteria, not current roadmap requirements. The maintainer
must review and approve or revise them before implementation begins.

## 7. Suggested longer-term roadmap

1. **First:** authorize or defer the filesystem replacement investigation.
   Close with tested mitigation or precise residual risk; do not conflate
   acceptance of a documented deviation with proof of safety.
2. **Second:** decide signing policy and reference-release strategy. If a new
   release is authorized, use clean-source schema-v2 provenance and retain
   checksums; compare a second runner only if reproducibility is a release
   criterion.
3. **Third:** decide whether to fund compatibility evidence for non-English
   UI and/or additional supported Windows host builds. Maintain current
   exclusions until evidence exists.
4. **Fourth:** consider narrowly authorized live collector validation only
   after constraining the collector's ancillary output and privacy scope.
5. **Ongoing:** preserve synthetic evidence, regression coverage, current
   status chronology, and report links. Defer optional feature ideas listed
   in the roadmap unless a user need and acceptance gate are approved.

This sequence does not imply a release, security, compatibility, or feature
commitment. The existing roadmap remains authoritative until the maintainer
approves and records a change.

## 8. Decisions requiring maintainer approval

1. Whether to authorize the proposed filesystem evidence-access security
   milestone, define the threat model/platform scope, and assign an identifier.
2. Whether to approve or defer Authenticode signing and whether the existing
   unsigned `release/` remains the reference distribution.
3. Whether to authorize additional compatibility testing for non-English UI;
   Windows 10 remains excluded unless the support decision itself changes.
4. Whether a narrowly scoped live V06 collector validation is still valuable,
   given its owner-resolved gate status and current ancillary collection
   scope.

No decision is required to preserve the current V10 or R1 dispositions. This
report makes no new acceptance claim and does not authorize implementation.
