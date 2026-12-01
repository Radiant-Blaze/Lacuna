# Lacuna v0.1 — Independent Review

Verdict: PASS

Date/commit: 2026-12-01 / review target `f7758d6`

Reviewer: Codex independent review

## Gate results

| Command | Result | Evidence |
|---|---|---|
| `uv sync --dev` | PASS | `Resolved 28 packages; Checked 28 packages`. Ran with a temporary `UV_PROJECT_ENVIRONMENT` to avoid the locked repository `.venv`. |
| `uv run pytest -q` | PASS | `128 passed, 2 skipped in 84.60s`; skips are source/model symlink creation denied by this Windows host. |
| `uv run pytest tests/security -q` | PASS | `26 passed, 1 skipped in 5.13s`; the skip is the same symlink limitation. |
| `uv run pytest -q -m slow` | PASS | `1 passed, 129 deselected in 26.38s`. |
| `uv run pytest tests/integration/golden -q` | PASS | `2 passed in 5.39s`. |
| `uv run pytest tests/unit/ingest tests/security/test_limits.py -q` | PASS | `10 passed in 2.06s`. |
| `uv run pytest tests/integration/cli -q` | PASS | `14 passed in 2.90s`. |
| `uv run pytest tests/unit/analyze -q` | PASS | `34 passed in 45.70s`. |
| `uv run ruff check .` | PASS | `All checks passed!` |
| `uv run mypy src` | PASS | `Success: no issues found in 49 source files`. |
| `uv run lacuna version` | PASS | `lacuna 0.1.0`. |
| `uv run lacuna verify tests/fixtures/bundles/clean_minimal` | PASS | `Sources: 10 (10 verified); Result: OK`. |
| `lacuna analyze --help`, `explain --help`, `catalog --help` | PASS after fix | Help now includes synopsis, reads/writes, exit codes, an example, and `docs/06-cli-ux.md`; all seven subcommands are covered by tests. |

The initial A7 gate run found open issues and returned G5 FAIL; the three exact G5 commands on that review commit passed (88 passed, 2 skipped; Ruff and mypy passed). Fixes were then made in the A1/A2/A3 ownership paths and all applicable A7 commands were rerun on `f7758d6`. G5 still requires supervisor verification of this updated review and final commit.

## Contract compliance

| Contract | Status | Evidence |
|---|---|---|
| Frozen model and analyzer interfaces | PASS | Read-only comparison of model/base protocols with `docs/03-architecture.md`; no contract edits. A direct `analyze_bundle` execution defect found during scenario testing was fixed without changing its signature (ISSUE-004). |
| Bundle path, manifest and integrity behavior | PASS with tested platform limit | Clean verification covers all 10 listed sources. Path/hash adversarial tests pass; two symlink creation tests cannot run on this Windows host. Parser reads now enforce the configured limit even after a stat/open race (ISSUE-001). |
| Finding IDs, titles, severity/confidence | PASS | `findings_catalog.py` matches all 14 documented IDs; new scenario tests produce every ID and check its expected severity/confidence, evidence, language, and clean/malformed counter-cases. |
| CLI flags, help and exit codes | PASS | CLI help tests cover all seven commands; existing CLI suite passes. No flag or exit code changed. |

## Finding audit

The new synthetic scenarios under `tests/fixtures/analyze/scenarios.py` were analyzed directly through `analyze_bundle`. `tests/unit/analyze/test_finding_scenarios.py` exercises positive and clean counter-scenarios for every ID, asserts expected severity/confidence, evidence references, bounded excerpts, non-empty explanation/alternatives/recommendations, conservative wording, and stable instance IDs. A malformed primary source produces 013 while the other finding IDs remain absent. Additional cases verify 005 suppression after a Security clear and 007/008 indeterminate status when the expected source is suppressed. The suite reports `34 passed`.

| Finding | Trigger/counter-case | Evidence and rubric | Language/alternatives |
|---|---|---|---|
| 001 | Security 1102; clean event-log case | Event reference; critical/high | Checked; benign alternatives populated |
| 002 | Audit policy 4719 weakening; unchanged policy | Event/fact evidence; high/high | Checked; benign alternatives populated |
| 003 | Event Log service stop; no stop event | Event reference; medium/medium | Checked; benign alternatives populated |
| 004 | Witnessed telemetry gap; regular cadence | Event references; medium/medium | Checked; benign alternatives populated |
| 005 | Retention gap; covered window | Fact evidence; medium/medium | Checked; suppressed where clear event explains the span |
| 006 | Future event timestamp; normal timestamp | Event reference; medium/high | Checked; benign alternatives populated |
| 007 | Sysmon execution without Security 4688; matching evidence | Fact evidence; high/medium | Checked; suppressed-source expectation is indeterminate |
| 008 | PowerShell invocation without 4104; matching evidence | Fact evidence; medium/medium | Checked; suppressed-source expectation is indeterminate |
| 009 | Sysmon stop; running service | Event/fact evidence; high/high | Checked; benign alternatives populated |
| 010 | Unmatched Sysmon executions with audit enabled; matched case | Event references; medium/medium | Checked; benign alternatives populated |
| 011 | Required source absent; complete source set | Fact evidence; high/high | Checked; limitation and next collection step present |
| 012 | Security channel disabled; enabled case | Fact evidence; medium/high | Checked; benign alternatives populated |
| 013 | Truncated XML; valid XML | Source reference; high/high for primary Security source | Checked; benign alternatives populated |
| 014 | Hash mismatch; intact source | Integrity reference; critical/high | Checked; benign alternatives populated |

## Security review

| Threat | Test/attempt | Result | Notes |
|---|---|---|---|
| XML entity, DTD and deep nesting | `uv run pytest tests/security -q` | PASS | 26 passed; one platform symlink skip. Defused XML and nesting checks inspected. |
| Traversal, reparse points and path manipulation | Security suite and `security/paths.py` review | PASS with platform limitation | Lexical/reparse checks inspected; symlink creation unavailable in this host. |
| Oversized source and read race | Bounded-read regression test; 2 MiB synthetic JSONL with `--max-source-mb 1 --allow-unverified` | PASS | `read_source_bytes` caps the actual read to `limit + 1`; the report records integrity and parse warnings without unbounded allocation. |
| Unsafe YAML construction / alias load | Security suite; `expectations.py` inspection | PASS | Uses `yaml.safe_load` and a bounded catalog read. |
| HTML injection and active content | Security suite, report writer inspection, golden tests | PASS | Autoescape/CSP behavior and static HTML constraints remain covered. |
| Hash mismatch / `--allow-unverified` | Security tests and synthetic oversized bundle | PASS | Integrity finding is retained; rejected source content is not read past the configured bound. |
| Network and child process during analysis | Static inspection and security suite | PASS | No product network/child-process behavior found in the reviewed analysis path. |
| Collector side effects | Static review and passing collector/security tests | PASS with test provenance limit | Read-only controls inspected; A7 did not independently rerun PowerShell smoke on a real host. |
| Report privacy and path containment | Report/CLI review, security tests, fixed-time goldens | PASS in tested paths | Reports omit analyst absolute paths; output-inside-bundle refusal remains covered. |

## Issues

### [MEDIUM] ISSUE-001 — Parser read could exceed the source cap after integrity override

- Evidence: The original reproducer used a manifest-consistent 512 MiB+ JSONL source and `--allow-unverified`; it reached parser handling after a `source_size_limit` issue. A1 commit `c46f1ba` now reads at most `Limits.source_bytes + 1`, detects growth after `stat()`, routes XML through the already validated bytes, and has `test_read_source_bytes_bounds_read_after_size_check_race`.
- Why it matters: `--allow-unverified` must not bypass resource limits.
- Recommendation: Keep the bounded reader at every parser boundary and retain the race regression test.
- Owner: A1 ingest / A5 security tests.
- Status: fixed; scoped result `10 passed`; full result `128 passed, 2 skipped`.

### [MEDIUM] ISSUE-002 — Per-command help omitted required UX contract details

- Evidence: Original `analyze`, `explain`, and `catalog` help omitted behavior, exit codes, examples, and the docs pointer. A3 commit `ce7927e` adds those details to all seven subcommands. `tests/integration/cli/test_subcommand_help.py` checks each required element; CLI suite: `14 passed`.
- Why it matters: Operators need the promised behavior and failure details from command help.
- Recommendation: Keep help text covered by the command-parameterized acceptance test.
- Owner: A3 CLI surface.
- Status: fixed and re-verified.

### [MEDIUM] ISSUE-003 — Finding scenarios did not cover positive and negative behavior for all IDs

- Evidence: The original suite directly asserted only 001 (golden) and 013 (malformed). A2 commit `b1ab6b5` adds positive and clean cases for all 14 IDs, a malformed-source indeterminate case, 005/007/008 suppression cases, and evidence/rubric/language/determinism assertions. `uv run pytest tests/unit/analyze -q`: `34 passed`.
- Why it matters: Finding triggers and conservative counter-cases need regression evidence.
- Recommendation: Maintain the full finding matrix when changing triggers or catalog conditions.
- Owner: A2 analysis.
- Status: fixed and re-verified.

### [HIGH] ISSUE-004 — Direct `analyze_bundle` failed on normal source references

- Evidence: Calling the documented engine API with a normally loaded bundle raised `TypeError: unhashable type: 'mappingproxy'` in `_source_assessments`; the CLI had masked this by wrapping refs. A2 commit `b1ab6b5` keys assessments by `SourceRef.id`. The new 14-ID scenarios call `analyze_bundle` directly; all 34 analyzer tests pass.
- Why it matters: The public analyzer API must accept `LoadedBundle` from `load_bundle` without a CLI-only workaround.
- Recommendation: Keep direct-engine scenario coverage in the analyzer suite.
- Owner: A2 analysis.
- Status: fixed and re-verified.

## Claims checked

| Claim | Method | Result |
|---|---|---|
| Clean fixture produces no trust findings | Fixed-time CLI analysis of committed clean fixture | Confirmed: `Findings: 0`. |
| Clear event produces a critical finding | Fixed-time analysis of clear-security fixture and new 1102 scenario | Confirmed; 001 is critical/high. |
| Malformed source becomes a finding without aborting analysis | Direct engine malformed-source scenario | Confirmed; 013 appears and other finding IDs do not fire. |
| Oversized source respects configured limits with `--allow-unverified` | Bounded-read unit test and 2 MiB source with 1 MiB configured cap | Confirmed; integrity/parse findings returned without unbounded read. |
| Every finding has trigger/counter-scenario evidence | 14-ID scenario matrix | Confirmed; all positives and clean counters pass. |
| CLI help documents behavior and exits | Parameterized help test for seven subcommands | Confirmed; all required fields appear. |
| Reports remain deterministic and packaged | Golden suite and prior independent G4 | Confirmed by golden pass and G4 record; A7 did not rebuild the wheel. |

## Residual risks / limitations

- Two symlink tests are skipped because this Windows host denies symlink creation.
- Windows PowerShell collector smoke and fresh wheel installation were not rerun during A7; earlier A4/A6/G4 evidence remains applicable to the untouched collector/package configuration.
- A7’s slow marker passed, but this review did not independently collect new throughput/RSS measurements; the A5 report records them.
- Windows console rendering displayed the em dash in the product title as a replacement character in this shell session; report files and golden output passed. This was not established as a product encoding defect.

## Verdict rationale

The initial A7 audit correctly rejected G5 with three open medium issues. The A1/A3/A2 remediations closed those issues and added regression tests; scenario testing also exposed and fixed the direct analyzer API defect. The full, security, slow, golden, lint, type, CLI, and bundle verification commands pass on merged commit `f7758d6`. No issue remains open. Review verdict: PASS. The supervisor must still independently record G5 after final validation.
