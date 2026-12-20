# Collector scope test results

**Status:** Offline characterization complete; scope-isolation tests blocked  
**Branch / HEAD:** `work/v1-evolution` / `17eeb8f574e46346401388314a0f627747c118fe`  
**Date:** 2026-12-01

## Commands run

```text
$ uv run pytest -q project/tests/collector project/tests/unit/test_collect_command.py project/tests/unit/ingest/test_collection_states.py
20 passed in 1.86s
```

```text
$ $out = Join-Path $env:TEMP 'lacuna-scope-audit-offline-17eeb8f574e46346'
$ powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\project\tests\collector\v06_offline_smoke.ps1 -OutputDir $out
V06 offline smoke preflight passed.
Task Scheduler selection, configured event cap, hash path, and truncation metadata were checked.
Dry-run and mocked failure/limit helpers passed; no event logs were queried.
No output directory created.
```

The PowerShell preflight invokes the collector only with `-DryRun`; it then
executes `event-limit.ps1`, which extracts production helpers and supplies
mock `Get-WinEvent` responses. Neither command queries live event logs. No
output directory was created. No system configuration was changed.

## Requirement results

| Required property | Result | Evidence / limitation |
|---|---|---|
| Selecting Task Scheduler does not invoke unrelated event exports | **Not proven as an isolation property** | Code inspection shows only the requested `$channelList` enters the event export loop. Existing tests verify Task Scheduler defaults and mapping, but do not instrument calls to prove excluded event exports are absent. |
| Excluded metadata collectors do not execute | **Cannot be tested yet** | There is no metadata selector. Audit confirms auditpol, channel inventory, host/service/Defender, registry, and Prefetch blocks run unconditionally in normal mode. An isolation test would fail against current behavior; implementing the selector is not authorized yet. |
| Manifest entries match selected outputs | **Synthetic only** | `test_v06_collector_bundle.py` verifies minimal synthetic source inventory, hashes, host-data rejection, and event counts. No normal live collector output was created. Its fixed command list and silent metadata omissions need a separate design decision. |
| Missing/inaccessible states classified correctly | **Mocked/synthetic only** | Existing PowerShell helper cases and synthetic bundle tests cover `channel_not_found`, `channel_disabled`, and `access_denied`. No end-to-end live channel failure was induced. Unknown errors at the `Get-WinEvent -ListLog` call site currently use `channel_not_found` as the default and may be mislabeled. |
| Resource caps remain enforced | **Verified offline** | Mock tests exercise limit + 1 lookahead, exact cap, truncation, and event retention; the event loop writes the configured maximum or fewer. |
| Failure and partial collection states remain accurate | **Partially verified offline** | Event and ingest fixtures preserve several collection states. Host/service/Defender/registry failures can be swallowed or represented as omitted/null/false; channel inventory catches failures silently. |
| Repeated runs deterministic where expected | **Synthetic only** | Ingestion fixtures and the V06 bundle validator compare stable output while excluding generated identifiers/timestamps. Live collector runs inherently include generated IDs and current timestamps; no repeated live runs occurred. |
| No unintended filesystem writes | **Dry-run only** | The dedicated preflight verified its requested output path remained absent. It does not provide system-wide filesystem tracing for normal collection. |

## Tests intentionally not added

No passing test can establish selected-only metadata execution because the
current collector exposes no metadata/source selector. Adding a test that
expects excluded collectors not to run would fail against the current
implementation; marking it expected-failure or skipped would create misleading
evidence. The isolation test cases are specified in
`project/docs/history/collector-scope-audit.md` and should be implemented as mocked call
traces only after the source-selection design and manifest behavior are
authorized.

Recommended mocked cases after approval:

1. `event-logs` + Task Scheduler calls only selected channel lookup/export;
   no other channel export or metadata collector is called.
2. Each metadata family selected individually invokes only its own collector.
3. An omitted channel option retains legacy defaults; explicitly empty or
   unsupported selections fail before any collector call, with no fallback to
   all sources.
4. The manifest lists exactly created outputs and separately represents
   intentional non-selection without disguising failures.
5. Not-found, disabled, permission, and generic errors produce distinct
   states.
6. Limits, partial writes, hash mismatch, and repeated stable output have
   synthetic regression coverage.

## Evidence boundary

The [V06 implementation report](./v0.6.md) records earlier synthetic and
mocked checks, including 85.49% ingest coverage and 206 passed / 3 skipped.
Those are historical V06 results, not a live scope-isolation test. This audit
did not query host logs, collect host metadata, create a bundle, or run the
existing live `project/tests/collector/smoke.ps1`.

The current V06 offline test result does not establish that `--channels`
isolates the full collector. The source audit establishes the opposite for
metadata actions. No source-isolation implementation was made because the
required scope and compatibility behavior remain subject to owner approval.
