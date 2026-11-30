# Lacuna — Prompt Folder

This folder is the **copy-paste layer** for building Lacuna with coding agents.
It does not replace the specifications; it tells an agent which files to read,
which slice it owns, and how to prove it is done.

**Canonical sources of truth, in order:**

1. `AGENTS.md` — operating contract
2. `docs/` — product, domain, architecture, schemas, testing, security, roadmap
3. `agents/A*.md` — the full task for each slice
4. `prompts/` — short wrappers around those tasks (this folder)
5. `STATE.md` — human-owned gate board

If a prompt here conflicts with `AGENTS.md` or a doc, the doc wins. Stop and
report the conflict.

---

## Folder map

```text
prompts/
  README.md              this file
  MASTER-PROMPT.md       paste into the lead agent (or use as your runbook)
  GATE-PROMPT.md         paste into an independent gate verifier
  workers/
    A0.md                bootstrap, model, bundle verify, fixtures
    A1.md                ingest parsers
    A2.md                analysis, expectations, findings
    A3.md                CLI, JSON/Markdown/HTML reports
    A4.md                read-only PowerShell collector
    A5.md                security, performance, golden hardening
    A6.md                release docs, license, packaging
    A7.md                independent review
```

---

## Two ways to run it

### A. Supervised (recommended)

You paste `MASTER-PROMPT.md` into one lead agent and append one of:

```text
Run W0 only. Stop after the G0 gate and report.
Run W1 only. Stop after the G1 gate and report.
Run W2 only. Stop after the G2 gate and report.
Run W3 only. Stop after the G3 gate and report.
Run W4 only. Stop after the G4 gate and report.
Run W5 only. Stop after the G5 gate and report.
```

You run the gate yourself or use `GATE-PROMPT.md` with a separate agent, then
update `STATE.md`. This is the safest mode because no agent marks its own gate.

### B. Autonomous

Paste `MASTER-PROMPT.md` and say:

```text
Run all waves W0–W5. Do not skip a gate. Stop immediately on a failed gate,
a contract change, a security issue, or real data. Produce the final package.
```

The lead must still run every gate and stop on failure. It may implement each
slice itself or delegate using `prompts/workers/`.

---

## Order

| Wave | Slice | Depends on | Gate |
|---|---|---|---|
| W0 | A0 Bootstrap | — | G0 |
| W1 | A1 Ingest | G0 | G1 |
| W1 | A2 Analysis | G0 (final gate after A1) | G1 |
| W1 | A4 Collector | G0 | G1 |
| W2 | A3 Surface | G1 (A1, A2, A4) | G2 |
| W3 | A5 Hardening | G2 | G3 |
| W4 | A6 Release | G3 | G4 |
| W5 | A7 Review | G4 | G5 |

A1, A2, and A4 may run in parallel **only** in separate worktrees or by one
sequential agent. A3 waits for A1/A2/A4. A5 waits for A3. A6 waits for G3. A7 is
last and read-only.

---

## How to use a worker prompt

Open the repository in the worker agent and paste the matching
`prompts/workers/A<n>.md` content. The worker prompt points to the full
`agents/A<n>.md`; the agent must read both.

The worker must:

- edit only its owned paths,
- leave `docs/`, `AGENTS.md`, `SUPERVISOR.md`, `STATE.md`, and other slices
  untouched,
- run its acceptance commands after the last edit,
- write `reports/A<n>.md` with real command output,
- commit on its branch,
- **not** mark a gate `PASS`.

---

## How to verify a report

Use `GATE-PROMPT.md` with a separate read-only agent, or do it yourself:

1. Read `reports/A<n>.md`.
2. `git show --stat <commit>` and `git diff <base>..<commit`.
3. Re-run the exact gate commands in `SUPERVISOR.md` §6 / `STATE.md`.
4. Check for out-of-slice edits, contract changes, stubs, real data, network
   calls, and claims without command output.
5. Update `STATE.md` only after the commands pass.

A `DONE` report is not a `PASS` gate.

---

## What to send back for product review

When you want me to review the build, send:

- `STATE.md` with gate rows and command evidence,
- `reports/A0.md` … `reports/A6.md`,
- `reports/review.md` from A7,
- the final `pytest`, `ruff`, and `mypy` output,
- `git log --oneline --decorate -20`,
- known limitations from `docs/11-risks.md` and the user guide.

I will check the evidence, not the prose, and route fixes to the owning slice.

---

## Rules for this folder

- Do not edit these prompts mid-run to match an implementation. They are
  instructions, not documentation of what was built.
- Do not let a worker edit `STATE.md` or a gate.
- Do not start a downstream slice on a failed gate.
- Do not add features that are not in `docs/09-roadmap.md`.
- Do not use real evidence, hostnames, credentials, or personal data.
- Use `$env:TEMP` and the venv `Scripts/` path on Windows; `/tmp` examples are
  illustrative.
