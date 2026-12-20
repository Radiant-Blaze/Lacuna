# V06 evidence package for maintainer review

**Implementation status:** `DONE_WITH_DEVIATIONS`  
**Formal V06 gate:** Pending; not accepted by this report  
**Evidence disposition:** `PARTIALLY VALIDATED`  
**Branch / HEAD at start:** `work/v1-evolution` / `17eeb8f574e46346401388314a0f627747c118fe`  
**Date:** 2026-12-01

## Scope and implementation evidence

The V06 implementation adds Task Scheduler Operational as the default event
source with canonical ID `evtx-task-scheduler`, reuses the bounded EVTX XML
path, and hardens channel-state de-duplication and collection error
classification. It does not change bundle schema or public source-kind
contracts. Synthetic tests distinguish missing, inaccessible, truncated,
malformed, empty, and valid evidence.

The existing [V06 implementation report](./v0.6.md) records the focused V06
suite, 85.49% ingest coverage, full suite of 206 passed and 3 skipped, Ruff,
Mypy, clean-bundle verification, and a dry-run. Those are historical recorded
results and were not rerun as part of this acceptance package.

## New offline evidence

This task added:

- `project/tests/collector/v06_offline_smoke.ps1`
- `scripts/release/validate_v06_collector_bundle.py`
- `project/tests/collector/test_v06_collector_bundle.py`
- `project/docs/history/V06-live-collector-validation.md`

Current full offline validation:

```text
$ uv run pytest -q
216 passed, 3 skipped in 69.66s

$ uv run ruff check .
All checks passed!

$ uv run ruff format --check .
125 files already formatted

$ uv run mypy src
Success: no issues found in 61 source files

$ git -c core.whitespace=cr-at-eol diff --check
No output; exit code 0.
```

The skips remain the three Windows symlink/reparse tests blocked by
`WinError 1314`. The dedicated offline preflight confirmed Task Scheduler
selection and a no-write dry-run; the output path remained absent. Synthetic
bundle checks verified source SHA-256 values, source inventory, XML event
counts, cap metadata, and failure-state representation. No event logs were
queried in this task.

## Gate criteria and disposition

| V06 criterion | Evidence | Disposition |
|---|---|---|
| Value, feasibility, privacy, limits, and priority recorded | `project/docs/history/v0.6.md` | Recorded |
| Bounded Task Scheduler source implementation | Prior V06 tests/report; offline default and cap checks | Verified offline |
| Missing, inaccessible, truncated, malformed, empty states distinguished | Synthetic bundle and mocked helper tests | Verified offline |
| At least 85% ingest coverage | Prior V06 report: 85.49% | Recorded; not rerun here |
| Live collector smoke on authorized Windows test host | No host authorized; current collector also collects ancillary system evidence | Not run |
| Live manifest and hash verification | No live bundle | Not run |
| Live deterministic/bounded output | No repeated live runs | Not run |

The live gap is not waived. The user selected offline-only validation and did
not authorize a collector change or ancillary evidence capture. Consequently,
this package does not claim that Task Scheduler collection works on a live
Windows host, nor that the live manifest/hash behavior was observed.

## Required maintainer decisions

1. Designate an isolated Windows test host or disposable Windows Sandbox and
   specify the permitted event channels, output directory, privilege level,
   and cleanup boundary.
2. Resolve the collector scope mismatch before any live run. The current
   collector lists state for seven channels and gathers audit policy,
   host/service/Defender metadata, and Prefetch file metadata even when the
   requested event export is Task Scheduler only. Either explicitly approve
   that complete output for the disposable test environment or separately
   authorize a narrowly scoped collector change. The latter was not
   authorized for this task.
3. After live evidence is available, review and decide the formal V06 gate
   status. This package does not modify supervisor-owned roadmap status.

## Proposed V06 disposition

Keep the implementation classified as `DONE_WITH_DEVIATIONS`; classify the
gate evidence as **PARTIALLY VALIDATED** and leave formal acceptance pending.
Do not begin V07 until the maintainer resolves the live-validation blocker and
the preceding gate.

No files were staged or committed. No push, tag, publication, deployment, or
destructive cleanup was performed.
