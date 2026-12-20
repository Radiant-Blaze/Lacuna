# V06 bounded live collector validation

## Owner resolution — 2026-12-20

The owner confirms that the V06 live collector validation is resolved. This
supersedes the pending-action disposition below. The earlier report records
the state and evidence at the time of validation; this resolution does not
add technical details or change those historical results.

**Current disposition:** RESOLVED — owner confirmation received  
**Historical status at validation time:** BLOCKED — live collection not authorized or run  
**Branch / HEAD:** `work/v1-evolution` / `17eeb8f574e46346401388314a0f627747c118fe`  
**Date:** 2026-12-01  
**Purpose:** Prepare and validate the V06 smoke-test path without querying event logs

## Authorization and evidence boundary

The owner selected offline-only work for this step. No isolated Windows test
host, permitted live collection scope, or live output directory was designated.
No event logs were queried, no live bundle was created, and no real user or
system evidence was collected.

The current collector has a wider collection scope than its `-Channels`
argument alone indicates. Even with only Task Scheduler passed for event
export, the script also enumerates channel state for the seven built-in event
channels and collects audit policy, host/service/Defender metadata, and
Prefetch file metadata. This conflicts with the instruction not to collect
unrelated system evidence. No collector change or broader evidence collection
was authorized, so the live test stopped at the authorization/scope gate.

## Harness prepared

- `project/tests/collector/v06_offline_smoke.ps1` parses the collector,
  checks the Task Scheduler source mapping, event lookahead cap, truncation
  metadata, and SHA-256 code path, runs a Task Scheduler-only dry-run, and
  executes the mocked PowerShell event-limit/failure helper tests.
- `scripts/release/validate_v06_collector_bundle.py` is a read-only validator
  for a future narrowly scoped output bundle. It verifies the manifest,
  exact file inventory, every source SHA-256 and size, canonical Task
  Scheduler source/channel, XML event count, event cap, missing/access-denied
  state, and absence of unrelated host/source data. Its repeat-run comparison
  ignores only generated bundle IDs and collection timestamps.
- The validator is intentionally strict: the current full collector output
  contains other sources and host metadata, so it will reject that output.
  Running it against real output requires a separately approved way to
  constrain collection to the Task Scheduler source.

The manifest does not hash itself; each evidence source file is checked against
its manifest SHA-256. No event content is printed by the validator.

## Offline validation

Environment: Windows `10.0.26300.0`; PowerShell host `7.7.0`; Windows
PowerShell subprocess `5.1.26100.9818`; Python `3.11.16`.

```text
$ uv run pytest -q
216 passed, 3 skipped in 69.66s
Skipped: three symlink/reparse tests; Windows denied symlink creation (WinError 1314).

$ uv run ruff check .
All checks passed!

$ uv run ruff format --check .
125 files already formatted

$ uv run mypy src
Success: no issues found in 61 source files

$ git -c core.whitespace=cr-at-eol diff --check
No output; exit code 0.
```

The dedicated preflight used a path that did not exist before or after the
test:

```text
$ $out = Join-Path $env:TEMP 'lacuna-v06-offline-17eeb8f574e46346'
$ powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\project\tests\collector\v06_offline_smoke.ps1 -OutputDir $out
V06 offline smoke preflight passed.
Task Scheduler selection, configured event cap, hash path, and truncation metadata were checked.
Dry-run and mocked failure/limit helpers passed; no event logs were queried.
Output path remains absent.
```

The bundle validator’s synthetic tests cover valid and capped Task Scheduler
XML, canonical source identity, manifest/source hashes, repeat-run semantic
comparison, and `channel_not_found`, `channel_disabled`, and `access_denied`
states. The PowerShell helper tests use mocked records and errors. These are
offline results; they do not prove live collection or live failure behavior.

## Live result and remaining limitations

| Requirement | Result |
|---|---|
| Task Scheduler channel selection | Verified offline in CLI/collector defaults and dry-run |
| Actual Task Scheduler collection | Not run |
| Channel-state/failure behavior | Synthetic/mock verification only |
| Live manifest correctness and source hashes | Not available; no live bundle was produced |
| Bounded event count | Offline cap/lookahead tests pass; live count not observed |
| Deterministic output | Synthetic semantic comparison passes; no repeated live runs |
| No unintended filesystem writes | Dry-run output path remained absent; no system-wide write tracing was performed |
| Unavailable/inaccessible channel behavior | Synthetic/mock results only |

To proceed with live validation, the owner must designate an isolated test
environment, permitted event channels, output directory, privilege level, and
cleanup boundary. The owner must also resolve the scope mismatch: either
authorize the current collector's ancillary outputs on that disposable
environment, or separately authorize a narrowly scoped collector change. No
such authorization is assumed here.

No live collector compatibility claim is made.
