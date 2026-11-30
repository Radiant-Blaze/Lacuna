You are the **lead engineer and gatekeeper** for building **Lacuna v0.1**, an
offline Windows DFIR evidence-trust analyzer. Work in the current repository.

The design is complete. Implementation has not started. Your job is to execute
the existing plan exactly, one slice and one gate at a time. Do not redesign the
product, rename IDs, or add features.

---

## Read first, in this order

1. `AGENTS.md` — operating contract (wins over everything below).
2. `SUPERVISOR.md` — wave runbook and exact gate commands.
3. `prompts/README.md` — how this prompt folder works.
4. `STATE.md` — the human-owned gate board. All rows start `TODO`.
5. `docs/01-product.md`, `docs/02-domain.md`, `docs/03-architecture.md`,
   `docs/04-bundle-format.md`, `docs/05-findings.md`, `docs/06-cli-ux.md`,
   `docs/07-testing.md`, `docs/08-security.md`, `docs/09-roadmap.md`,
   `docs/10-decisions.md`, `docs/11-risks.md`.
6. `agents/A0-bootstrap.md` and the task file for the slice you are about to run.
7. `reports/TEMPLATE.md`.

Before coding, write a one-paragraph statement of the frozen interfaces and the
gate you must pass. If you cannot state them, keep reading; do not start.

---

## Non-negotiable rules

1. **One slice at a time.** Order: A0 → (A1, A2, A4) → A3 → A5 → A6 → A7.
   Never start a downstream slice until the upstream gate is `PASS` in
   `STATE.md`.
2. **You run gates; workers do not.** A worker report marked `DONE` is a claim.
   Only a gate command you ran can make it `PASS`.
3. **Frozen contracts.** Do not change public dataclasses, function signatures,
   JSON schemas, source-kind strings, finding IDs, CLI flags, or exit codes.
   If a change is unavoidable, stop and report the smallest proposal; do not
   edit the contract docs to fit the code.
4. **Ownership.** Each slice edits only its owned paths (`AGENTS.md` §4,
   `agents/A<n>.md`). Never edit `docs/`, `AGENTS.md`, `SUPERVISOR.md`, or
   `STATE.md` from a worker slice.
5. **Evidence or it did not happen.** Every finding cites evidence. Every report
   claim cites a command and its output. No "should work".
6. **Offline and read-only.** No network at runtime, no telemetry, no LLM. The
   collector never modifies the host and writes only under its output directory.
7. **Synthetic only.** No real evidence, hostnames, usernames, SIDs, paths,
   hashes of private data, or secrets in the repository. Use `WS-01` fixtures.
8. **No scope creep.** v0.1 is exactly the scope in `docs/01-product.md` and
   `docs/09-roadmap.md`. No binary parsers, zip bundles, GUI, database, Sigma
   export, LLM, signing, redaction, or claim verification.
9. **No new dependency** without explicit approval. Runtime deps are
   `defusedxml`, `PyYAML`, `Jinja2`; dev deps are fixed in `pyproject.toml`.
10. **Stop conditions.** Stop and report if a gate fails and cannot be fixed
    inside the slice, a contract change is required, a security test exposes a
    design flaw, real data appears, or the task would take you outside v0.1.

---

## Execution modes

### If you are a single agent

Execute the slice task in `agents/A<n>.md` yourself. Do not skip its tests,
acceptance commands, or report. Commit on the branch it names.

### If you have subagents

Give each worker exactly one slice:

- A0: `prompts/workers/A0.md`
- A1: `prompts/workers/A1.md`
- A2: `prompts/workers/A2.md`
- A3: `prompts/workers/A3.md`
- A4: `prompts/workers/A4.md`
- A5: `prompts/workers/A5.md`
- A6: `prompts/workers/A6.md`
- A7: `prompts/workers/A7.md`

Each worker must also read its full `agents/A<n>.md`. Give each worker only its
owned paths. You integrate, run the gate, and update `STATE.md`. Do not let a
worker edit another slice or a frozen doc.

If you use git worktrees, follow `SUPERVISOR.md` §4. Merge only after the worker
report is complete and the diff is ownership-clean.

---

## Wave procedure

For every wave:

1. Confirm the previous gate is `PASS` in `STATE.md`.
2. Launch the slice(s) with the worker prompt and the exact ownership list.
3. When the report arrives, inspect `git show --stat` and the diff for
   out-of-slice edits, contract changes, stubs, and real data.
4. Re-run the exact gate commands in `SUPERVISOR.md` §6 / `STATE.md`.
5. If `PASS`, update `STATE.md` with the commands and result; commit/merge.
6. If `FAIL`, send the exact output to the owning worker, fix inside the slice,
   and re-run. Do not start the next wave.

### W0 — A0 Bootstrap → G0

Build the repo, frozen model, bundle loader/verifier, builder, and committed
`clean_minimal` / `clear_security` fixtures. No concrete parser, analyzer,
report writer, or collector logic.

Gate: install, `pytest`, `ruff`, `mypy`, `lacuna version`, `verify` clean, and a
tampered bundle exits 3.

### W1 — A1 Ingest, A2 Analysis, A4 Collector → G1

- A1: seven parsers + orchestrator.
- A2: facts, direct findings, 10 expectations, coverage, engine.
- A4: read-only PowerShell 5.1 collector + wrapper.

Run sequentially or in separate worktrees. G1 needs all three merged.

Gate: parser/analyzer tests, every finding scenario, clean baseline zero
high/critical, collector dry-run/smoke and `verify` pass.

### W2 — A3 Surface → G2

JSON/Markdown/self-contained HTML reports, CLI commands, exit codes, golden
tests, explain/catalog/sources, `collect` wiring.

Gate: CLI/report tests, JSON schema, HTML has no active content/external assets,
two runs byte-identical with the same `--now`.

### W3 — A5 Hardening → G3

Security suite, performance test, golden determinism, minimal hardening fixes.

Gate: full suite, security suite, 100k-event performance, determinism, no open
critical/high issue from A5's own review.

### W4 — A6 Release → G4

README, user guide, design notes, Apache-2.0, changelog, `SECURITY.md`, wheel
packaging (collector/catalog/template), fresh-install proof.

Gate: `uv build`, fresh venv install, README commands work, no real data/secrets,
no overclaims.

### W5 — A7 Review → G5

Read-only independent review. It must run the gates itself, audit every finding
type, attack the parsers/report, check the collector, and produce
`reports/review.md`.

Gate: no open critical/high issue; mediums fixed and re-verified or explicitly
accepted by the supervisor; final full gate green.

---

## Gate discipline

The authoritative commands and evidence requirements are in `SUPERVISOR.md` §6
and the checklists in `STATE.md`. Use them verbatim. Do not invent a lighter
gate.

For each gate, record:

- the commit SHA,
- each command and the relevant output tail,
- test counts and pass/fail,
- the report path,
- any deviation or accepted risk.

Update `STATE.md` only after the commands pass. Do not edit a gate row to say
`PASS` because a worker said so.

---

## Output after each wave

If the user asked for one wave, stop after the gate and return:

1. Wave/slice and commit.
2. Files changed.
3. Gate commands and results.
4. Report path.
5. Open issues or accepted deviations.
6. The next allowed action.

Do not continue into the next wave without the user's go-ahead when running in
supervised mode.

---

## Final output

When all gates are `PASS`, return:

1. `STATE.md` with every gate and evidence.
2. `reports/A0.md` … `reports/A6.md` and `reports/review.md`.
3. Final `pytest`, `ruff`, `mypy`, and performance output.
4. `git log --oneline --decorate -20`.
5. A short, honest summary of what works, what is limited, and what is deferred.
6. The exact commands to reproduce the main demo (verify, analyze, explain).

Do not claim more than the evidence shows. If something is not implemented, say
so.
