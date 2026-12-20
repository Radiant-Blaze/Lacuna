# Post-refactor Development Baseline

**Review date:** 2026-12-20  
**Branch:** `main`  
**HEAD:** `ccc3cc6a0c1308c88c00fd0dd8c1f13dfbc39a33`  
**Worktree at review start:** clean  
**Recovery branch:** `backup/pre-refactor-32642f4` at the pre-refactor V1 setup commit

This is a read-only baseline review after the structural refactor. It records
implementation and validation observed at this revision. It does not change
the roadmap's formal milestone dispositions or authorize a public release.

## Git baseline

The latest commits are:

| Commit | Message |
|---|---|
| `ccc3cc6` | `refactor: remove superseded repository paths` |
| `ceddc7d` | `refactor: reorganize Lacuna project structure` |
| `32642f4` | `ver 1.0 setup initialization` |
| `a0e879f` | `test: remove duplicate legacy collector smoke test` |
| `0002fca` | `docs: update Lacuna candidate guidance` |
| `51f6f66` | `test: add Windows Sandbox validation harness` |
| `f8d08c9` | `test: add V06 collector bundle validator` |
| `14c9251` | `feat(release): add standalone Windows CLI and installer` |

The refactor is represented by two commits because the removal of superseded
paths was recorded separately after the initial structural commit. The
recovery branch remains available. The working tree was clean at the start;
validation created only ignored tool caches under `.cache/`.

## Repository architecture

```text
Lacuna/                         application package and CLI workflows
src/lacuna/                     reusable product implementation
collector/                      read-only Windows PowerShell collector
project/tests/                  sole test tree and synthetic fixtures
project/docs/                   handbook, roadmap, user/dev/architecture docs, history
packaging/windows/              PyInstaller spec and source installers/launcher
scripts/release/                build, release verification, measurement, Sandbox harnesses
release/                        committed 1.0.0 Windows x64 distribution
```

`Lacuna/` is the app-facing layer. `src/lacuna/` is the core package and
contains models, bounded ingestion, analysis, expectations, reporting,
security primitives, shared utilities, and the collector wrapper. The
architecture documentation states the intended dependency direction: the app
imports core; core does not import `Lacuna`.

The CLI command modules orchestrate core operations. They do not duplicate
parsers, analyzers, report writers, or collector implementation. The
`Lacuna` distribution package name is capitalized to keep the application
separate from the importable core package name `lacuna`.

### Application lifecycle

```text
Windows lacuna.cmd -> Lacuna.exe -> PyInstaller starts Lacuna/__main__.py
Python console script -> Lacuna.cli:main
python -m Lacuna -> Lacuna/__main__.py -> Lacuna.cli:main
                                      |
                                      v
                             build_parser / dispatch
                                      |
                                      v
                 Lacuna/cli_commands/<command> workflow
                                      |
                                      v
       src/lacuna model, ingest, analyze, report, collect, utilities
                                      |
                                      v
                          output and exit status
```

There is one parser and dispatcher in `Lacuna/cli.py`; both the console
script and module startup use `main`. `Lacuna/__init__.py` is descriptive and
does not perform startup work. `src/lacuna/__init__.py` defines the core
package version. Command errors generally return documented exit codes;
unexpected analysis errors are reported without a traceback unless `--debug`
is set. Argparse's `SystemExit` is translated to a return code by `main`.

Core imports were checked: `src/lacuna` has no imports from `Lacuna`, while
the application imports core modules. Runtime resources are resolved relative
to their package (`report/templates` and `catalog`); the collector wrapper
tries the development-tree script and then the packaged resource. The
standalone build spec names `Lacuna/__main__.py` and adds both repository root
and `src` to analysis paths.

Bundle, catalog, and output paths supplied by a user are interpreted relative
to the process working directory when they are relative. That is normal CLI
behavior and should be stated in future user guidance if it causes confusion;
it is not an implicit project-root lookup. Test fixtures in some tests are
also referenced relative to the repository root, so invoking the test suite
from a different current directory is not established as supported.

No circular dependency or duplicate application implementation was found in
the import direction. A maintainability concern is that command modules mix
argument-specific workflow, presentation, and error handling. This is
currently modest and covered by integration tests; splitting them further
would not be justified without a demonstrated change need.

## Core responsibility map

- `src/lacuna/model/`: bundle, event, fact, finding, report, and ingestion
  structures, plus manifest parsing and source integrity verification.
- `src/lacuna/ingest/`: bounded parsers for supported text/JSON/XML source
  formats and bundle ingestion orchestration.
- `src/lacuna/analyze/`: inventory, source integrity/trust, capability
  coverage, facts, expectations, correlation, finding assembly, and final
  report model construction.
- `src/lacuna/catalog/`: built-in expectation catalog data.
- `src/lacuna/report/`: JSON, Markdown, and HTML rendering and file writes.
- `src/lacuna/security/` and `src/lacuna/util/`: path and size protections,
  XML/text handling, hashing, IDs, and time utilities.
- `src/lacuna/collect.py`: PowerShell discovery, command construction,
  collection preconditions, and process exit status handling.
- `collector/LacunaCollect.ps1`: Windows collection behavior. The collector
  is separate from offline bundle analysis and must be validated with
  authorized Windows evidence before making live-host claims.

## Test organization and coverage

All test code is under `project/tests/`. Unit tests cover models, parsers,
analysis, reports, and collection command construction. Integration tests
cover CLI commands and golden reports. Security tests cover hostile text,
malformed inputs, limits, paths, catalog data, and side effects. Packaging
tests cover release manifests, installers, and Sandbox bootstrap mechanics.
Collector tests include synthetic PowerShell harnesses and offline bundle
validation. Fixtures are synthetic; common builders live under
`project/tests/fixtures/`.

The tests exercise meaningful regression surfaces across bundle integrity,
bounded parsing, analyzer states/findings, report schemas/goldens, hostile
input rendering, CLI exit codes, collector command construction, and package
integrity. This review did not run coverage instrumentation, so no current
coverage percentage is claimed.

Important remaining test gaps:

- Three symlink/reparse-point tests skip on this Windows token with WinError
  1314. Their behavior needs a runner that can create the relevant links.
- Collector integration tests are offline or mocked. No live host collection
  was performed in this review, and no live evidence was accessed.
- The historical Sandbox harness tests bootstrap logic, but no Sandbox guest
  was launched for this review.
- Windows 10 and non-English Windows UI compatibility remain unverified.
- Installation tests cover important idempotence/overwrite/path cases, but
  exhaustive Windows PATH permutations, endpoint protection interference,
  and every shell/session refresh behavior are not established.
- No current coverage report was generated; historical percentages should
  not be presented as current-tree coverage.

## Release state

`release/` is the one committed Windows x64 distribution location. It
contains the one-folder `release/Lacuna/` application and
`Lacuna-1.0.0-win-x64.zip` with a detached SHA-256 sidecar. The application
folder contains the executable, runtime files, `lacuna.cmd`, user installer
and uninstaller, manifest, file checksums, license, README, and verifier.

Checks performed in this review:

- `release/Lacuna/Verify-LacunaRelease.ps1 -ReleaseDirectory .\release\Lacuna`:
  passed; 42 manifest-listed files, Lacuna 1.0.0.
- `release/Lacuna/Lacuna.exe version`: `lacuna 1.0.0`.
- `Lacuna.exe --help`: passed and lists the implemented commands.
- Packaged `Lacuna.exe verify` on the synthetic `clean_minimal` bundle:
  passed, 10/10 sources verified.
- Packaged `collect ... --dry-run`: passed and wrote no files.
- ZIP SHA-256 matched its sidecar:
  `64ee968eca2faedbfe5fc538ac6cd7421a13b181afcd563bf869a23aeb3c5e5b`.
- The verifier reported 42 manifest-listed files. The ZIP and sidecar are
  separate additional files in `release/`.

The release was not rebuilt or replaced. Its manifest records source revision
`17eeb8f574e4` and `source_tree_dirty: true`, which predates the release and
refactor commits. This is a provenance limitation of the existing artifact,
not a reason to silently regenerate it during this audit. The executable is
unsigned and reproducible byte-for-byte builds have not been established.
The recorded platform evidence is Windows 11 x64 build 26300; it does not
prove Windows 10 or other Windows configurations.

## Validation results

Environment: repository Windows 11 x64 workspace, PowerShell, existing
`.venv`; no Sandbox and no host evidence collection.

| Command | Result |
|---|---|
| `.\.venv\Scripts\python.exe -m pytest -q -rs` | 247 passed, 3 skipped in 67.28s |
| `.\.venv\Scripts\python.exe -m ruff check .` | passed |
| `.\.venv\Scripts\python.exe -m ruff format --check .` | passed; 139 files already formatted |
| `.\.venv\Scripts\python.exe -m mypy src Lacuna` | passed; 62 source files |

The skips are `project/tests/packaging/test_windows_release.py` (reparse
point case), `project/tests/security/test_paths.py`, and
`project/tests/unit/model/test_paths.py`; each was blocked by unavailable
symlink/reparse creation privileges (WinError 1314 or equivalent). Offline
wheel/sdist and PyInstaller packaging were validated during the preceding
refactor work, not rerun here. Their previous results remain historical
evidence, not fresh commands in this review.

## Documentation accuracy

`AGENTS.md`, the handbook, architecture overview, user guide, and development
guide describe the new `Lacuna/`, `src/lacuna/`, `project/tests/`, and
`project/docs/` layout. The roadmap preserves separate implementation,
validation, and formal disposition fields. V05–V10 dispositions were not
changed by this review. The post-v1 audit row still explicitly limits its
scope to revision `17eeb8f574e4`.

The V08 historical scope line in the roadmap names the old
`src/lacuna/cli_commands/` location. That path describes the layout at the
time of V08; current CLI command workflows are in `Lacuna/cli_commands/`.
Historical report references to old paths are also intentionally retained as
historical evidence.

## Prioritized opportunities

| Priority | Improvement and evidence | Proposed bounded work | Dependencies / risk | Complexity |
|---|---|---|---|---|
| High | Fresh independent whole-tree review is still listed as pending in the roadmap. The post-v1 report predates the release and structural commits. | Review current clean HEAD, roadmap claims, release provenance, and all current gates; record findings without inferring acceptance. | Independent reviewer and clean checkout. No source change unless concrete defects are found. Risk: review may uncover blocking defects. | Small–Medium |
| High | Three path-security/release-verifier tests did not execute because symlink/reparse creation was blocked. | Run the focused tests on an authorized Windows runner with required privileges; retain platform skips elsewhere. | Suitable runner; test behavior and privilege boundaries need review. | Small |
| Medium | Release manifest identifies old revision `17eeb8f574e4` and a dirty source tree; the artifact is unsigned and reproducibility is not established. | Decide release provenance/signing policy, then define an artifact-to-source attestation and clean-build evidence before any new distribution. | Maintainer decision on signing, provenance, and whether to produce another release. Do not replace the committed artifact before approval. | Medium |
| Medium | Collector behavior has only offline/mock validation in the current review; live collection remains platform/configuration dependent. | If live-host claims are needed, authorize an isolated Windows test host and tightly scoped synthetic collection; verify manifest, hashes, bounds, and output side effects. | Explicit host authorization and an agreed collection scope. No real-user evidence. | Medium |
| Low | Some test fixtures and static collector tests assume repository-root current directory. | Either document root invocation (current behavior) or add narrowly scoped test path anchoring if alternate-CWD test execution becomes a requirement. | A demonstrated developer workflow need; risk is path churn in tests. | Small |
| Low | CLI workflow modules combine dispatch-facing validation, core orchestration, formatting, and error presentation. | Keep as-is unless a concrete command expansion exposes duplicated behavior; then extract only shared, tested workflow pieces. | No current blocker; refactoring now adds churn without user-visible value. | Medium |

## Recommended next milestone

**Identifier:** `R1` (un-numbered gate; do not label it V10 or change V10's
formal disposition)  
**Name:** Fresh post-refactor acceptance review  
**Objective:** Establish whether the current committed tree and existing
release evidence meet the repository's stated gates after the refactor.

**Scope:** A read-only independent review of `ccc3cc6`, its parent refactor
commit, current handbook/roadmap claims, application/core dependency
direction, packaging references, and committed release integrity. On a runner
with suitable privileges, execute the three skipped symlink/reparse tests.
Record exact commands, results, environmental skips, artifact provenance
limitations, and any concrete defects.

**Exclusions:** No V10 restart, no source refactor, no release rebuild or
replacement, no public release, no Sandbox, no real-host evidence collection,
no signing, and no formal acceptance change by the reviewer.

**Deliverables:** Independent review report; focused defect list if any;
repeatable test output for the path-security cases where possible; maintainer
decision on the release-manifest provenance gap and remaining roadmap
disposition.

**Acceptance criteria:** The reviewer checks the full current tree and
release from a clean checkout; reconfirms the release verifier and checksums;
repeats full quality checks; runs the three path-security tests on a capable
runner or records the exact blocker; confirms no stale current-layout
references or hidden generated artifacts; and makes no unsupported milestone
or platform claim. Maintainer acceptance remains a separate decision.

**Dependencies and blockers:** Independent reviewer, suitable Windows runner
for reparse tests, and maintainer decision if the release provenance issue
requires new artifacts. Public release remains blocked by the existing
roadmap's fresh whole-tree review requirement and any unresolved maintainer
release decisions.

This is the strongest next step because it closes the existing review gate
before adding features. If it passes, the maintainer can decide whether to
open a small V1.0.1 release-assurance milestone for provenance and installation
edges. No V1.0.1 scope is committed by this document.

## Explicitly unverified assumptions

- No claim is made about Windows 10, non-English Windows UI, other Windows
  builds, or environments not listed in the existing validation records.
- No current live collector run, Sandbox guest run, test-coverage percentage,
  fresh package build, or independent whole-tree acceptance is claimed.
- ZIP hash equality establishes consistency with its sidecar only; it does
  not prove publisher identity or source authenticity.
- The release manifest's source revision and dirty-tree fields are recorded
  values; this review did not reconstruct the exact source working tree used
  for that build.
- This review does not authorize a new release, change formal milestone
  dispositions, or establish legal admissibility of evidence.
