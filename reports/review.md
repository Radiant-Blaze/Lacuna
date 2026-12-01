# Lacuna v0.1 — Independent Review

Verdict: FAIL  
Date/commit: 2026-12-01 / review base `e099ef6` (G4)  
Reviewer: Codex independent review

## Gate results

| Command | Result | Evidence |
|---|---|---|
| `uv run pytest -q` | PASS | `88 passed, 2 skipped in 42.73s`; both skips are symlink creation denied by this Windows host. |
| `uv run pytest tests/security -q` | PASS | `26 passed, 1 skipped in 1.80s`. |
| `uv run pytest -q -m slow` | PASS | `1 passed, 89 deselected in 45.67s`. |
| `uv run pytest tests/integration/golden -q` | PASS | `2 passed in 0.67s`. |
| `uv run ruff check .` | PASS | `All checks passed!` |
| `uv run mypy src` | PASS | `Success: no issues found in 49 source files`. |
| `uv run lacuna version` | PASS | `lacuna 0.1.0`. |
| `uv run lacuna verify tests/fixtures/bundles/clean_minimal` | PASS | `Sources: 10 (10 verified); Result: OK`. |
| Clean fixture analysis (`--now 2026-11-30T12:00:00Z`) | PASS | `Findings: 0`; report files were written. |
| Clear-security fixture analysis (`--now 2026-11-30T12:00:00Z`) | PASS | `Findings: 1 | critical 1`; judgment says the Security event log was cleared. |
| `lacuna analyze --help`, `explain --help`, `catalog --help` | FAIL contract | Help output contains argparse synopsis and options only; it omits documented read/write behavior, exit codes, example, and pointer to `docs/06-cli-ux.md`. |

All `uv` commands above ran with `UV_PROJECT_ENVIRONMENT` set to a temporary environment because the checkout `.venv` could not be removed (`Access is denied`). The initial full suite and remaining gate sequence completed with exit code 0.

## Contract compliance

| Contract | Status | Evidence |
|---|---|---|
| Frozen model and analyzer interfaces | No divergence found in the sampled declarations | Read-only comparison of model/base protocol declarations with `docs/03-architecture.md`; no signature change identified in the inspected paths. |
| Bundle path, manifest and integrity behavior | Partially checked | `verify clean_minimal` returned 0 with all 10 sources verified; adversarial path and hash tests are included in the passing security suite. Oversized unverified ingestion defect is ISSUE-001. |
| Finding IDs and catalog | Partial | `findings_catalog.py` contains all 14 IDs. Only 001, 011, 013, and 014 were observed through independent new scenarios; no comprehensive trigger/evidence/rubric audit is established for the other IDs. Coverage gap is ISSUE-003. |
| CLI flags and exit codes | Partial | The observed help/verify commands worked. Required subcommand help content is absent (ISSUE-002). |

## Finding audit

Three new synthetic bundles were built under the system temporary directory and analyzed with the fixed `--now` value. A synthetic Security 1102 event produced `LAC-EV-001`; truncated XML produced `LAC-EV-013`; and a manifest-consistent source larger than the configured cap, analyzed with `--allow-unverified`, produced integrity finding `LAC-EV-014` and proceeded to ingestion. The two committed bundles additionally show clean output with zero findings and the expected critical 001 golden.

| Finding | Trigger verified | Evidence correct | Severity/confidence | Language | Counter-case |
|---|---|---|---|---|---|
| 001 | Yes | Synthetic Security event 1102; clear-security golden | Critical/high as cataloged | Observed text states the log was cleared | Clean fixture has zero findings |
| 002 | No independent trigger | Not verified | Not verified | Not verified | Not verified |
| 003 | No independent trigger | Not verified | Not verified | Not verified | Not verified |
| 004 | No independent trigger | Not verified | Not verified | Not verified | Not verified |
| 005 | No independent trigger | Not verified | Not verified | Not verified | Not verified |
| 006 | No independent trigger | Not verified | Not verified | Not verified | Not verified |
| 007 | No independent trigger | Not verified | Not verified | Not verified | Not verified |
| 008 | No independent trigger | Not verified | Not verified | Not verified | Not verified |
| 009 | No independent trigger | Not verified | Not verified | Not verified | Not verified |
| 010 | No independent trigger | Not verified | Not verified | Not verified | Not verified |
| 011 | Yes, as required-source absence in new minimal bundles | Evidence points to absent required source/kind | High in output | Does not claim compromise | Clean comprehensive fixture has zero findings |
| 012 | No independent trigger | Not verified | Not verified | Not verified | Not verified |
| 013 | Yes | Truncated XML parse warning cited in finding | Medium in output | Describes parse failure | Clean fixture has zero findings |
| 014 | Yes | Manifest-consistent 512 MiB JSONL source over the 512 MiB cap was marked `source_size_limit` | Critical in output | Describes integrity failure | Normal clean fixture verifies and has zero findings |

No claim is made that the untested finding definitions are incorrect. The absent scenario evidence itself is a confirmed test-contract gap (ISSUE-003).

## Security review

| Threat | Test/attempt | Result | Notes |
|---|---|---|---|
| XML entities, DTDs, deep XML | `uv run pytest tests/security -q` | PASS | Suite passed; parser uses defused XML and depth checks per code inspection. |
| Traversal, symlink and path manipulation | Security suite and `security/paths.py` review | PASS with platform limitation | Symlink creation test skipped on this Windows host; lexical path checks and reparse-point handling inspected. |
| Oversized source and resource exhaustion | Built three temp bundles; analyzed 512 MiB JSONL over configured 512 MiB cap with `--allow-unverified` | FAIL, ISSUE-001 | Ingestion continues after size-integrity issue; `_decode.py`/`auditpol_csv.py` use unbounded `read_bytes()` on parser paths. |
| YAML unsafe construction / alias load | Security suite; `expectations.py` inspection | No confirmed defect | Uses `yaml.safe_load` and bounded catalog read. |
| HTML injection and active content | Security suite, `report/html.py` review | No confirmed defect | Jinja autoescape and restrictive CSP; A5 security suite passed. |
| Hash mismatch / allow-unverified | New oversized bundle; security tests | Integrity finding produced | Despite finding 014, the parser resource limit is not enforced before reading (ISSUE-001). |
| Output path containment / report privacy | CLI/report code and passing tests inspected | No confirmed defect in sampled checks | Analyst output paths are printed to console; the report path contract was not independently exhaustively fuzzed. |
| Network and child processes during analysis | Static inspection and tests | No confirmed product invocation | Security tests passed; product analysis path is Python-only in inspected orchestrator. |
| Collector side effects | Static review; platform test report | No confirmed defect | PowerShell smoke test was not independently rerun in this review; Windows collector security tests passed as part of the suite. |

## Issues

### [MEDIUM] ISSUE-001 — Parser reads oversized unverified source before enforcing cap

- Evidence: `src/lacuna/ingest/_decode.py` `read_source_bytes` checks `stat()` before `read_bytes()`, but parsers can still be invoked for size-integrity errors when `--allow-unverified` is used; `src/lacuna/ingest/auditpol_csv.py` uses `path.read_bytes()` directly. A newly generated synthetic bundle with a manifest-consistent 536,870,914-byte JSONL source reported `source_size_limit`, then `lacuna analyze ... --allow-unverified` exited 0 and generated a report with `LAC-EV-013` alongside `LAC-EV-014`. The oversized file was larger than `Limits.source_bytes` (536,870,912 bytes).
- Why it matters: `--allow-unverified` must not bypass the resource-exhaustion boundary; a crafted bundle can force large allocations despite the configured per-source cap.
- Recommendation: enforce a bounded read at every parser entry and ensure sources rejected for size are not opened during ingestion, while preserving the documented `--allow-unverified` behavior and evidence finding.
- Owner: A1 ingest (with A5 security regression coverage).
- Status: open.

### [MEDIUM] ISSUE-002 — Per-command help does not meet the frozen UX contract

- Evidence: `docs/06-cli-ux.md` §10 requires each subcommand help to describe reads/writes, exit codes, an example, and the documentation pointer. `uv run lacuna analyze --help`, `explain --help`, and `catalog --help` show only argparse usage, positional arguments, and option flags. `src/lacuna/cli.py:76-96` defines these parsers without descriptions or epilog text.
- Why it matters: Operators cannot discover the command’s side effects and failure codes from its promised help interface; the implementation diverges from a frozen CLI contract.
- Recommendation: add contract-compliant help descriptions/epilogs and CLI tests for every subcommand.
- Owner: A3 CLI surface.
- Status: open.

### [MEDIUM] ISSUE-003 — Finding scenarios do not prove positive and negative behavior for every ID

- Evidence: `docs/07-testing.md` §1 says every finding requires positive and negative tests; `STATE.md` G1 checklist also requires a scenario producing every finding ID. Search of `tests/` found only a direct finding-ID assertion for `LAC-EV-013` in `tests/security/test_malformed_sources.py`; the clear-security golden exercises 001. The independent temp cases additionally exercised 011, 013, and 014, but no isolated positive/negative test pair was found for IDs 002–010 or 012. A passing full suite does not establish those behaviors.
- Why it matters: Trigger conditions, evidence links, severity/confidence, conservative language, and clean/indeterminate suppression behavior for most findings lack regression proof, leaving the core evidence judgments insufficiently reviewable.
- Recommendation: add synthetic positive and negative or indeterminate scenario tests for each finding, including the documented 005 suppression and 007/008 suppressed-source cases; assert evidence references, rubric, alternatives, and language.
- Owner: A2 analysis (with A5/A7 verification).
- Status: open.

## Claims checked

| Claim (from README/report) | Method | Result |
|---|---|---|
| Clean fixture gives no trust findings | Analyze committed clean bundle with fixed `--now` | Confirmed: `Findings: 0`. |
| Clear event produces a critical finding | Analyze committed clear-security bundle and a new one-event 1102 bundle | Confirmed; 001 appears as critical. |
| Malformed source becomes a finding, not a traceback | Analyze new truncated-XML bundle | Confirmed: 013 appears; command completed. |
| Oversized inputs respect configured limits | Analyze manifest-consistent oversized JSONL with `--allow-unverified` | Not confirmed; the file proceeded into parser flow; ISSUE-001. |
| Command help documents behavior and exit codes | Run `analyze`, `explain`, and `catalog --help` | Not confirmed; ISSUE-002. |
| All 14 finding types have scenario evidence | Inspect test assertions and compare with IDs | Not confirmed; ISSUE-003. |
| Package can be built and installed | Prior G4 evidence in `STATE.md` and `reports/A6.md` | G4 records independent PASS; this review did not rebuild/install the wheel. |

## Residual risks / limitations

- Findings 002–010 and 012 were not independently triggered and audited in this review; the existing tests do not provide the required per-ID positive/negative evidence.
- Windows denied source-symlink creation, so two symlink tests were skipped.
- PowerShell collector smoke and fresh wheel installation were not rerun during A7; prior A4/A6/G4 evidence remains the available evidence.
- The performance test passed at the documented test marker, but this A7 run did not independently collect memory or throughput figures.
- Windows console output rendered the em dash in `Lacuna 0.1.0 — evidence trust assessment` as a replacement character in this shell session; report file output and golden tests passed. This appears to be console encoding behavior and was not established as a product defect.

## Verdict rationale

The mandatory A7 test and static commands pass, and the reviewed XML/YAML/report controls show no confirmed critical/high security issue. However, three medium issues remain open: parser-level size enforcement can be bypassed via `--allow-unverified`; required subcommand help content is missing; and most finding IDs lack the positive/negative scenario evidence required by the frozen testing contract. `docs/11-risks.md` does not explicitly accept these issues. Under `agents/A7-review.md` §5, G5 cannot pass until each medium issue is fixed and re-verified or explicitly accepted by the supervisor in that risk document. Verdict: FAIL.
