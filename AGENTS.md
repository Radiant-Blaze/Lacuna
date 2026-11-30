# Lacuna — AGENTS.md

**Status:** design complete (2026-11-30). Implementation not started.
**This file is the operating contract for every coding agent in this repository.**

Read this file completely before touching anything. Then read your assigned
`agents/A*.md` file. If the two disagree, this file wins; stop and report the
conflict.

---

## 1. What we are building

**Lacuna** is an offline, evidence-first DFIR tool for Windows hosts. It answers
a question that extraction tools do not:

> Before I trust this timeline, which telemetry was blind, when was it blind,
> and what evidence proves that?

The product consumes a **Lacuna bundle** (a directory of native Windows exports
plus a hash manifest), verifies integrity, inventories every source, evaluates
declarative expectations about what evidence should exist, and emits
explainable findings. It does not extract every Windows artifact and it does not
replace a timeline explorer. It is an **evidence trust layer** that runs before,
or alongside, timeline and claim analysis.

v0.1 is a Python 3.11+ CLI (`lacuna`) plus a read-only PowerShell collector. It
supports synthetic and real bundles containing EVTX XML exports, `auditpol /r`
CSV, channel-state JSON, host-snapshot JSON, file listings (Prefetch metadata),
targeted `.reg` exports, and normalized JSONL events. Report formats: JSON,
Markdown, and one self-contained HTML file.

**Positioning:** claim-centric verification research exists (CAFE, DFRWS APAC
2026); agent-artifact forensics exists (AgentDFIR). Lacuna is source-centric:
it assesses whether the evidence sources can support any claim at all, before a
claim is made. Do not describe it as novel research or as a replacement for
either.

---

## 2. Read order

Every agent reads, in this order:

1. `AGENTS.md` (this file)
2. `docs/01-product.md` — vision, users, scope, non-goals
3. `docs/03-architecture.md` — components, frozen interfaces, dependency rules
4. The contract docs relevant to the slice:
   - ingest / collector: `docs/04-bundle-format.md`
   - analysis: `docs/02-domain.md`, `docs/05-findings.md`
   - CLI / reports: `docs/05-findings.md`, `docs/06-cli-ux.md`
5. `docs/07-testing.md` and `docs/08-security.md`
6. Your `agents/A*.md` task file
7. `reports/TEMPLATE.md`
8. `STATE.md` — confirm the preceding gate is `PASS`
9. If you were launched from `prompts/workers/A<n>.md`, read that wrapper too.
   It is a convenience layer and never overrides this file, the docs, or your
   full `agents/A<n>.md` task.

Do not start if your gate is not `PASS`. Do not mark your own gate `PASS`; the
human supervisor does that.

---

## 3. Non-negotiable rules

1. **Stay inside your slice.** Modify only the paths listed under "Owns" in your
   task file. Add new files only inside those paths. Never reformat or "clean
   up" another slice.
2. **Contracts are frozen.** Public dataclasses, function signatures, JSON
   schemas, source-kind strings, finding IDs, exit codes, and CLI flags in
   `docs/03-architecture.md`, `docs/04-bundle-format.md`,
   `docs/05-findings.md`, and `docs/06-cli-ux.md` are interfaces. Do not change
   them silently. If a change is genuinely required, stop, write a proposal in
   your report, and ask the supervisor. Do not "fix" a contract by editing both
   sides.
3. **Evidence or it did not happen.** Every finding must carry at least one
   evidence reference (event, artifact, fact, or integrity failure). No finding
   may be inferred from a hunch. If data is missing, the result is
   `indeterminate`, not a finding.
4. **Absence is not innocence.** Missing or malformed evidence must surface as a
   collection/parse/trust finding, never as "clean". Never let a parser skip an
   input silently.
5. **Offline and read-only.** The analyzer performs no network I/O. The
   collector performs no writes outside its output directory, no service
   changes, no log clearing, no registry writes, no credential access, and no
   execution of collected content. Never execute a path or string from a bundle.
6. **Deterministic output.** No wall-clock reads in analyzers or report writers.
   Time comes from `AnalysisOptions.now_utc`. Sort every collection before
   serialization. Two runs over the same bundle and the same `--now` must be
   byte-identical (except paths requested by the user).
7. **Tests are the proof.** A feature without a test that fails when the feature
   is broken is not delivered. Run the scoped tests while you work and the full
   gate once at the end. Paste real command output in your report.
8. **No real personal data.** Test fixtures use synthetic hosts, users, SIDs,
   paths, and events. Never commit a real bundle, real hostname, username, IP,
   hash of private data, or log excerpt. Never commit secrets.
9. **No scope creep.** v0.1 does not include: binary EVTX or registry parsing,
   zip bundles, a GUI, a database, LLM calls, Sigma conversion, live response,
   fleet management, cloud APIs, or claim-level verification. These are
   backlog items, not implementation tasks.
10. **No new runtime dependency without approval.** Runtime dependencies are
    fixed: `defusedxml`, `PyYAML`, `Jinja2`. Dev dependencies are fixed:
    `pytest`, `pytest-cov`, `hypothesis`, `jsonschema`, `ruff`, `mypy`,
    `types-PyYAML`. Standard library first.
11. **Python and tooling.** Python `>=3.11`; development on 3.15 is fine. Use
    `uv`. CLI parsing uses `argparse`. UTC, timezone-aware datetimes only.
12. **Safe failure.** A malformed source is downgraded to a parse warning plus a
    finding; it must not abort analysis of other sources. A malformed manifest,
    hash mismatch, or path escape aborts with a non-zero exit code.

---

## 4. Repository map and ownership

| Path | Owner | Purpose |
|---|---|---|
| `pyproject.toml`, `uv.lock`, `.gitignore`, `.github/workflows/ci.yml` | A0 | Build, deps, CI |
| `src/lacuna/__init__.py`, `__main__.py`, `errors.py`, `cli.py` (skeleton) | A0 | Package entry points |
| `src/lacuna/model/**` | A0 | Frozen data model, bundle loader/verifier |
| `src/lacuna/ingest/base.py`, `ingest/registry.py` (initial) | A0 | Parser protocol and registry |
| `src/lacuna/analyze/base.py` | A0 | Analyzer protocol, `AnalysisContext`, options |
| `src/lacuna/report/base.py` | A0 | Report writer protocol |
| `src/lacuna/security/**` | A0 (skeleton), A5 | Limits, safe XML, path and text sanitization |
| `src/lacuna/util/**` | A0 | Hashing, time, deterministic IDs |
| `tests/conftest.py`, `tests/fixtures/builders.py`, `tests/fixtures/bundles/**` | A0 | Shared synthetic bundle builders |
| `src/lacuna/ingest/*.py` (concrete parsers), `ingest/registry.py` (registrations) | A1 | Seven source parsers |
| `tests/unit/ingest/**`, `tests/fixtures/ingest/**` | A1 | Parser tests and local helpers |
| `src/lacuna/analyze/*.py` (concrete analyzers), `src/lacuna/catalog/**` | A2 | Inventory, integrity, expectations, corroboration, coverage, engine |
| `tests/unit/analyze/**`, `tests/fixtures/analyze/**` | A2 | Analyzer tests and local helpers |
| `src/lacuna/report/**`, `src/lacuna/cli.py` (commands) | A3 | JSON/Markdown/HTML writers, CLI commands |
| `tests/unit/report/**`, `tests/integration/cli/**` | A3 | Report and CLI tests |
| `tests/integration/golden/**` | A3 initial, A5 final | Golden snapshots; A5 owns final verification |
| `collector/**`, `src/lacuna/collect.py`, `tests/collector/**` | A4 | PowerShell collector and wrapper |
| `tests/security/**`, `tests/perf/**` | A5 | Adversarial and performance tests; minimal hardening patches |
| `README.md`, `LICENSE`, `CHANGELOG.md`, `SECURITY.md`, `docs/user-guide.md`, `docs/design-notes.md` | A6 | Release surface |
| `reports/A0.md` … `reports/A7.md` | each agent | Evidence of work |
| `reports/review.md` | A7 | Independent review |
| `STATE.md`, `SUPERVISOR.md`, `prompts/**` | human supervisor | Gate/run control and copy-paste prompt layer |

`docs/00-*.md` through `docs/12-*.md` are **specifications owned by the
supervisor**. Agents read them and may propose corrections in their report, but
must not rewrite them.

---

## 5. Workflow

1. Read the files in section 2 and confirm your gate.
2. Create a branch named `agent/A<n>-<slug>` (A0 uses `agent/A0-bootstrap`).
   Commit only your slice. Do not push.
3. Implement the task file's deliverables in order.
4. While working: run the narrow tests for files you just changed. Do not run the
   whole suite after every edit.
5. Before reporting: run every acceptance command in your task file, plus
   `uv run pytest -q`, `uv run ruff check .`, and `uv run mypy src`.
6. Write `reports/A<n>.md` from `reports/TEMPLATE.md`. Every claim needs the
   command and the observed result. No "should work", no invented output.
7. Commit the report with the code. Mark your task status in the report; do not
   edit `STATE.md`.
8. Stop. The supervisor runs the gate independently.

If a required file is missing, a contract is inconsistent, or a test cannot be
made deterministic, report `BLOCKED` with the exact error and what you tried.
Do not invent a workaround that changes the architecture.

---

## 6. Verification commands

Run from the repository root:

```bash
uv sync --dev
uv run ruff check .
uv run mypy src
uv run pytest -q
uv run lacuna version
uv run lacuna verify tests/fixtures/bundles/clean_minimal
```

Slice-specific commands are in each agent file. On Windows, the collector smoke
test uses `powershell -NoProfile -ExecutionPolicy Bypass -File ...`; it is
skipped on non-Windows CI.

A change is not verified because tests exist. It is verified when the command
was run after the last edit and its output is in the report.

---

## 7. Report format

Use `reports/TEMPLATE.md`. Required sections:

- Status: `DONE` / `DONE_WITH_DEVIATIONS` / `BLOCKED`
- Commit SHA and branch
- Scope delivered (what exists now that did not before)
- Files changed (exact paths)
- Contract changes (must be `none`; if not, exact proposal)
- Commands run (verbatim command + relevant output)
- Tests added (name + the bug each would catch)
- Evidence (test output, CLI output, hashes; no claims)
- Decisions and deviations from the task file
- Known issues / limitations
- Self-assessment table against the acceptance checklist (Pass/Fail + proof)

Keep it factual. The supervisor will reject reports that say "all tests pass"
without the command and its tail output.

---

## 8. Contract changes and escalation

Frozen contracts are listed in section 3. A proposed change must include:

1. The exact current signature/schema.
2. The exact proposed change.
3. Why the current contract cannot satisfy the task.
4. Which agents/files are affected.
5. The smallest migration.

The supervisor decides. Until approved, implement to the current contract.
Never edit a frozen doc to match your code.

Stop and escalate if:

- Your gate is not `PASS`.
- A test requires network, elevation, or real evidence.
- A parser must execute or fetch something.
- You believe a finding can be emitted without evidence.
- You need to modify a file owned by another agent.
- The task would take you outside v0.1 scope.

---

## 9. Definition of Done (global)

A slice is done only when all are true:

- Every deliverable in the task file exists and is reachable from the CLI or a
  documented API.
- The slice's acceptance commands pass after the last edit.
- New behavior has tests that would fail if the behavior regressed.
- Malformed inputs produce warnings/findings, not tracebacks.
- Output is deterministic under `--now`.
- No network, no writes outside owned paths, no execution of bundle content.
- No `TODO`, `pass`, placeholder, or "implement later" in shipped paths.
- Docstrings explain invariants and risks, not obvious syntax.
- The report is complete and honest.

---

## 10. Wave plan (short)

| Wave | Agents | Gate |
|---|---|---|
| W0 | A0 Bootstrap | Foundation tests, verify command, frozen interfaces |
| W1 | A1 Ingest, A2 Analysis, A4 Collector (parallelizable) | Parser + analyzer + collector gates |
| W2 | A3 Surface | CLI produces valid JSON/MD/HTML reports |
| W3 | A5 Hardening | Security, performance, golden, determinism |
| W4 | A6 Release | Fresh install, docs, license, build |
| W5 | A7 Review | No open critical/high review issues |

Full detail: `docs/09-roadmap.md`. Run control: `SUPERVISOR.md`.

---

## 11. One-paragraph domain reminder

A source is `trusted` only when it was collected, parsed, covers the window, and
has no integrity findings. `degraded`, `suppressed`, and `unavailable` are
distinct states with distinct reasons. A clear event suppresses one channel, not
the whole host. A gap is only a finding when another source demonstrates
activity in that interval or a suppression event explains it. A finding states
what the evidence shows, what it does not show, benign alternatives, and the
next collection step. Never call a host compromised; call the evidence
insufficient, degraded, or suppressed.
