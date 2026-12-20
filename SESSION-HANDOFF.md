# Session handoff

## Current goal

V09 was accepted with documented deviations. V10 candidate evidence is complete
with documented deviations and V10 was accepted. The post-v1 independent audit
is complete and read-only. Do not tag, publish, sign, or deploy.

## Owner direction — 2026-12-20

- Windows 10 testing is removed from remaining work; Windows 10 is outside
  supported configurations.
- The owner confirms the V06 live collector validation is resolved. The
  historical validation report has a dated resolution note; no additional
  technical details were provided in this direction.
- Remaining decisions: whether to pursue non-English Windows UI validation,
  suitable-runner symlink/reparse tests, signing and executable
  reproducibility, and fresh whole-repository acceptance. Release actions
  still require explicit authorization.

## Current state

- V08 acceptance evidence was rerun: 28 report/CLI/golden tests, 14
  injection/navigation tests, and 232 full-suite passes with 3 environmental
  symlink/reparse skips. The roadmap records V08 as accepted with documented
  deviations; V09 was not marked accepted.
- V09 Sandbox guest validation passed through the dedicated Windows
  PowerShell 5.1 bootstrapper: 51 analyzer tests passed in 15.09 seconds,
  bootstrapper and harness exit codes were 0, host evidence validation
  reported `passed`, and the config-matched remote-session PID exited.
- Focused bootstrapper/checker tests passed (12); the packaging suite passed
  20 tests with 1 environmental symlink skip; the full suite passed 244 tests
  with 3 environmental symlink skips.
- Repository Ruff lint/format and Mypy checks passed. PowerShell 5.1 parser
  checks passed for the final scripts.
- V09 was accepted with documented deviations by maintainer direction.
- V10 preparation set the package and release metadata to 1.0.0 and added the
  support/security/release-candidate policy evidence.
- V10 candidate gate completed: 244 tests passed, 3 environmental symlink/reparse
  tests skipped; Ruff, format, Mypy, lock check, offline build, version, and
  synthetic verification passed.
- V10 was accepted with documented deviations.
- The post-v1 independent audit is complete and read-only. It found no high or
  critical implementation defect and documented compatibility, signing,
  reproducibility, privilege, and uv-trampoline residual risks.
- Branch cleanup created `main` at the existing HEAD and removed all other
  local branch names after confirming their tips were ancestors of that HEAD.
  Stale worktree metadata was pruned only after confirming the four recorded
  worktree directories no longer existed.

## Repository state and caution

- Branch: `main` (only local branch)
- HEAD: `17eeb8f574e46346401388314a0f627747c118fe`
- HEAD did not change during branch cleanup. No Git remote is configured.
- Preserve the existing dirty and untracked work. The V10 pass changed version,
  packaging, documentation, golden, and test files without staging or
  committing them.
- All work remains unstaged and uncommitted. No push, tag, publication,
  signing, release, or deployment occurred.
- Preserve every pre-existing modification, deletion, and untracked file.
- Branch-only history was not lost: every removed branch tip was already
  reachable from the original HEAD. No tests were run for this Git-only
  housekeeping change.

## Next steps

1. Read this handoff, `project/docs/handbook.md`,
   `project/docs/roadmap.md`, `reports/v0.9.md`, and
   `reports/v1.0-release-candidate.md`,
   `reports/v1.0-final-audit.md`.
2. Recheck branch, HEAD, and the complete dirty/untracked state before any
   future edits.
3. V10 and the post-v1 audit are complete. No further implementation or audit
   work is authorized without new direction.
4. The owner decides whether to pursue non-English UI and symlink/reparse
   validation, signing or executable reproducibility, and fresh whole-tree
   acceptance.
5. Keep all existing work uncommitted. No tagging, publishing, signing, or
   deployment is authorized.
6. At the end of every chat, update `README.md` and `SESSION-HANDOFF.md` with
   all completed changes, verification results, repository state, and next
   steps.

## V07 continuation - 2026-12-08

### Current state

- V06 focused validation via `uv run python -m pytest` passed:
  64 collector/ingest tests passed and ingest coverage was 85.49%.
- V07 Task Scheduler-to-process correlation is complete.
- Missing, malformed, limited, and duplicate correlation inputs are covered.
- Directly affected validation passed: 68 analyzer, CLI, and golden tests.
- Full suite passed: 232 passed, 3 environmental skips.
- Repository-wide Mypy, Ruff lint, Ruff formatting, and whitespace checks pass.
- Fixed the collector's omitted source-selection binding and sources reparse guard.
- `reports/v0.7.md` records the implementation and limits.
- V07 is recorded in the roadmap as accepted with documented deviations.

### Historical resume notes

- Read the handbook and roadmap before continuing the ordered milestones.
- Preserve dirty/untracked work; do not change public finding IDs, schemas, or
  source strings without approval.
- Do not commit, push, tag, publish, sign, or mark a gate accepted.

## V08 continuation - 2026-12-08

### Current state

- V08 added Markdown contents navigation and an HTML finding index.
- Public report/CLI schemas and contracts remain unchanged.
- V08 acceptance passed: 28 report/CLI/golden tests.
- Injection and report-navigation suite passed: 14 tests.
- Full suite passed: 232 passed, 3 environmental symlink/reparse skips.
- Ruff, formatting, Mypy, and whitespace checks passed.
- Fixed-time golden Markdown/HTML snapshots and clean hashes were updated.
- `reports/v0.8.md` records the implementation and limits.

### Historical resume notes

The roadmap now records V08 as accepted with documented deviations, including
the three environmental symlink/reparse skips. V09 work followed after the
V08 gate review; see the current handoff at the top of this file.

## V09 continuation - 2026-12-08

### Current state

- V09 host compatibility/performance evidence is complete with deviations.
- Windows 11 build 26300, standard-user token, en-US culture/UI, and Python
  3.11.16 repository venv were recorded.
- Packaging suite: 8 passed, 1 symlink skip.
- Isolated 100k-event benchmark: 4.55 seconds, 21,978 events/s.
- Full suite: 232 passed, 3 environmental skips.
- Ruff, formatting, and Mypy passed in the previously recorded host run.
- Sandbox diagnosis found a marker/output-directory collision, launcher-PID
  monitoring instead of remote-session monitoring, and the uv trampoline's
  host-only base-Python path. The wrapper now separates logs, maps the base
  Python installation read-only, verifies guest results, and closes the
  config-specific remote-session PID.
- An earlier Windows Sandbox guest run passed 51 analyzer tests in 15.61
  seconds; the final bootstrapper run and its 15.09-second result are recorded
  in the follow-up below.
- `reports/v0.9.md` records the exact evidence and remaining limitations.
- Recommend ACCEPT WITH DOCUMENTED DEVIATIONS for maintainer consideration;
  formal V09 acceptance remains pending.

### Bootstrapper follow-up - 2026-12-08

- Added `scripts/release/run_sandbox_guest_bootstrap.ps1` and replaced the
  generated nested bootstrap command with a short explicit PowerShell 5.1
  `-File` LogonCommand.
- The guest result records runtime, identity, OS, paths, stages, exceptions,
  separate harness stdout/stderr, and atomic completion status. The host
  validates the complete result and only closes the remote session whose
  command line still matches this run's unique `.wsb` path.
- The final real guest run used Windows Sandbox guest build 26100 with
  networking disabled; 51 tests passed in 15.09 seconds. The host checker
  returned `state=passed`; `REMOTE_SESSION_EXITED=True`; no matching session
  process remained.
- One intermediate run completed the guest tests but failed closure
  verification because the CIM process view was transiently stale. The
  wrapper now waits up to 30 seconds for the exact config-bound process to
  disappear; the final real Sandbox rerun passed.
- `reports/v0.9.md` records diagnosis, commands, results, external Microsoft
  documentation, and remaining deviations. V09 remains
  `DONE_WITH_DEVIATIONS`; maintainer acceptance is still required.

### Next

- The maintainer decides whether to formally accept V09 with the documented
  deviations.
- Do not begin V10 before that gate decision and explicit authorization.
- Preserve dirty/untracked work and do not stage or publish it.
