# Lacuna — Supervisor Runbook

This file is for the human running the implementation agents. It is not a task
file and no agent may edit it.

The design is split into seven agent slices. Each slice has a self-contained
task file in `agents/`, a report path in `reports/`, and a gate in `STATE.md`.
You run the gate; the agent does not.

---

## 1. Preflight

Required on the machine:

- Git
- `uv` (0.13+)
- Python 3.11+ (3.15 is installed here)
- Windows PowerShell 5.1 for the collector smoke test (Windows only)
- No network access is required by the product at runtime; `uv sync` needs
  network for dependencies.

Commands:

```bash
git init
git add .
git commit -m "Lacuna: research, specification, and agent plan"
uv sync --dev
```

If the repository already exists, do not overwrite the user's history. Confirm
`STATE.md` says implementation has not started. Read `prompts/README.md` for the
copy-paste workflow; the canonical specs remain `AGENTS.md`, `docs/`, and
`agents/`.

---

## 2. How to launch an agent

Each `agents/A*.md` file ends with a **Launch prompt**. Paste that prompt into
the coding agent after opening the repository root. The shorter wrappers in
`prompts/workers/A*.md` point to the same full task and are the recommended
copy-paste surface. Use `prompts/MASTER-PROMPT.md` for the lead/orchestrator and
`prompts/GATE-PROMPT.md` for an independent gate verifier. The prompt tells the
agent:

- which files to read first,
- which paths it owns,
- that contracts are frozen,
- which commands to run,
- where to write its report,
- that it must not mark the gate.

Do not paraphrase the prompt. Do not give the agent additional features. If the
agent asks for a contract change, stop and decide; do not let it edit the
contract docs.

Recommended agent settings:

- Working directory: repository root.
- Permissions: read/write inside the repository; shell allowed for `uv`,
  `pytest`, `ruff`, `mypy`, `git`, and PowerShell (A4 only).
- No network tools unless the dependency install requires them.
- No access to real evidence directories.

---

## 3. Sequential path (recommended)

Run one agent at a time. This is slower but eliminates merge conflicts and makes
review trivial.

| Step | Agent | Wait for | Then run |
|---|---|---|---|
| 1 | A0 Bootstrap | report + commit | G0 commands |
| 2 | A1 Ingest | report + commit | G1 ingest commands |
| 3 | A2 Analysis | report + commit | G1 analysis commands |
| 4 | A4 Collector | report + commit | G1 collector commands |
| 5 | A3 Surface | report + commit | G2 commands |
| 6 | A5 Hardening | report + commit | G3 commands |
| 7 | A6 Release | report + commit | G4 commands |
| 8 | A7 Review | review report | G5 commands |

After each step:

1. Read `reports/A<n>.md`.
2. Inspect `git show --stat <commit>` and `git diff <gate>..<commit>` for
   out-of-slice edits.
3. Run the gate commands yourself. Paste the tail output into `STATE.md`.
4. Set the row to `PASS` or `FAIL`. Do not start the next agent on `FAIL`.

---

## 4. Parallel path (optional, faster)

A1, A2, and A4 share no files after A0. They may run in separate worktrees:

```bash
git worktree add ../lacuna-A1 -b agent/A1-ingest
git worktree add ../lacuna-A2 -b agent/A2-analysis
git worktree add ../lacuna-A4 -b agent/A4-collector
```

Give each agent its own worktree path and the same launch prompt. Each worktree
runs `uv sync --dev` independently. When all three reports are `DONE`:

```bash
git checkout main
git merge --no-ff agent/A1-ingest
git merge --no-ff agent/A2-analysis
git merge --no-ff agent/A4-collector
```

Resolve conflicts only in files that should not have been touched. A conflict in
`src/lacuna/ingest/registry.py` is expected only from A1. A conflict in
`tests/fixtures/builders.py` is a scope violation; inspect before resolving.

A3 must run after A2 (it imports the report model). A5 must run after A1–A4. A6
after A5. A7 last.

Do not run two agents in the same worktree at the same time.

---

## 5. Reviewing an agent report

Reject or send back a report if any of these are true:

- It says "tests pass" without the command and output.
- It changed files outside its ownership.
- It changed a frozen contract or a doc in `docs/`.
- It added a runtime dependency.
- It committed a real bundle, hostname, username, IP, or secret.
- It used `TODO`, `pass`, or a stub in a shipped path.
- It emits a finding without evidence.
- It claims a gate passed.
- It added features outside v0.1.
- It ran the full slow suite repeatedly instead of scoped tests and one final
  gate (process smell, not a correctness failure).

Check the evidence, not the prose. Then run the gate.

Useful commands:

```bash
git show --stat <commit>
git diff <base>..<commit> -- docs/ AGENTS.md SUPERVISOR.md STATE.md
git status --short
rg -n "TODO|FIXME|pass  #|NotImplemented" src tests collector
rg -n "requests|urllib|http://|https://|socket" src collector
rg -n "eval\(|exec\(|subprocess|os\.system|Start-Process" src collector
```

Some `https://` references are legitimate documentation URLs in finding
references; inspect them, do not ban them blindly.

---

## 6. Gate commands

Run from the merged repository root.

**Platform note:** examples use `/tmp` and POSIX venv paths. On PowerShell use
`$env:TEMP` and the venv `Scripts/` directory. `uv run` works on both.

### G0

```bash
uv run pytest -q
uv run ruff check .
uv run mypy src
uv run lacuna version
uv run lacuna verify tests/fixtures/bundles/clean_minimal
# Cross-platform tamper: copy, flip one byte in the first source.
uv run python -c "import shutil,pathlib; s=pathlib.Path('tests/fixtures/bundles/clean_minimal'); d=pathlib.Path('bad-bundle'); shutil.rmtree(d, ignore_errors=True); shutil.copytree(s,d); p=next((d/'sources').iterdir()); b=bytearray(p.read_bytes()); b[0]^=1; p.write_bytes(b); print(p)"
uv run lacuna verify bad-bundle; echo "exit=$?"
```

### G1

```bash
uv run pytest tests/unit/ingest tests/unit/analyze -q
uv run pytest tests/collector -q          # Windows only; dry-run/smoke
```

### G2

```bash
uv run pytest tests/unit/report tests/integration/cli -q
uv run lacuna analyze tests/fixtures/bundles/clear_security -o /tmp/lacuna-out \
  --format json,md,html --now 2026-11-30T12:00:00Z
uv run python -m json.tool /tmp/lacuna-out/report.json > /dev/null
```

### G3

```bash
uv run pytest -q
uv run pytest tests/security tests/perf tests/integration/golden -q
```

### G4

```bash
uv build
python -m venv /tmp/lacuna-venv
/tmp/lacuna-venv/bin/pip install dist/*.whl   # Windows: /tmp/lacuna-venv/Scripts/pip
/tmp/lacuna-venv/bin/lacuna --help
```

### G5

```bash
uv run pytest -q
uv run ruff check .
uv run mypy src
```

---

## 7. Handling failures

| Symptom | Action |
|---|---|
| Gate command fails | Send the exact output to the same agent; do not start downstream |
| Contract mismatch | Supervisor decides; update the contract doc, then notify all affected agents before they start |
| Out-of-slice edit | Revert that hunk; require the agent to redo inside ownership |
| Missing report evidence | Send back; the agent must rerun and paste output |
| Agent claims completion with stubs | Reject; enumerate the stubs and require implementation |
| Real data committed | Stop, remove from history, rotate anything exposed, require synthetic fixtures |
| Test is flaky | Require deterministic time injection and sorting; do not retry-loop |

If an agent is genuinely blocked, record the blocker in `STATE.md` and decide:
fix the contract, split the slice, or reassign. Do not let a blocked slice hide
behind a later agent.

---

## 8. Final review package

When all gates are `PASS`, ask the reviewer agent (A7) to produce
`reports/review.md`. Then send the following to the product owner:

1. `STATE.md` with all gates and evidence.
2. `reports/A0.md` … `reports/A6.md`.
3. `reports/review.md`.
4. The output of the final gate commands.
5. `git log --oneline --decorate -20`.
6. Known limitations from `docs/11-risks.md` and the user guide.

Do not send a summary that is more optimistic than the evidence. If something is
not implemented, say so.

---

## 9. What "good" looks like

- A clean bundle produces no high-severity findings.
- A bundle with a cleared log produces one critical finding with the 1102 event
  and a clear statement of what is now unknown.
- A bundle missing process telemetry produces a finding only when audit policy
  and observed activity justify the expectation.
- The HTML report is readable offline and contains no active content.
- The JSON report is stable and machine-consumable.
- The collector is obviously read-only.
- An analyst can explain every finding to a skeptical reviewer using the cited
  evidence.
- The tool never says "the host was compromised". It says what the evidence
  supports and what it cannot support.
