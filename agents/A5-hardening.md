# A5 — Hardening: Security, Performance, Determinism

**Wave:** W3 (after A1–A4, G2 `PASS`)
**Gate:** G3 (supervisor-run)
**Owns:** security tests, performance tests, golden verification, minimal
hardening fixes.
**Must not:** add features, change frozen contracts, weaken tests to pass, or
introduce dependencies.

---

## 1. Read first

1. `AGENTS.md`
2. `docs/08-security.md` (threat model and §7 test plan)
3. `docs/07-testing.md` §8–§11
4. `docs/03-architecture.md` §9–§11
5. `docs/05-findings.md` §6–§7 (report escaping)
6. `docs/11-risks.md`
7. All prior `reports/A0.md` … `reports/A4.md`
8. `STATE.md` (G2 must be `PASS`)

If G2 is not `PASS`, stop.

---

## 2. Objective

Prove the tool is safe on hostile input, bounded in time/memory, deterministic,
and honest about its limits. Fix only the defects those tests expose. Do not
expand scope.

---

## 3. Ownership

```text
tests/security/**
tests/perf/**
tests/integration/golden/**
src/lacuna/security/**            # hardening helpers
reports/A5.md
```

You may make **minimal** patches outside these paths for security/resource bugs
(parser limit, escaping, path check) only if:

- the fix is small and directly tied to a failing security test,
- you list every changed file/line in the report,
- you do not change a public signature, schema, finding ID, or CLI behavior,
- you do not add a dependency.

If a fix needs a contract change, stop and report `BLOCKED` with the proposal.

---

## 4. Deliverables

### 4.1 Security suite

Implement the tests in `docs/08-security.md` §7. They must be end-to-end where
possible (bundle → CLI → report), not just helper unit tests.

Required files/tests:

**`tests/security/test_xml.py`**

- XXE: `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///<canary>">]>` in an event;
  assert the source is rejected/parse-failed (`LAC-EV-013`), the canary content
  is absent from the report, and the canary file is not read (use a sentinel
  path/permission; on Windows, check no content leaks).
- External entity/DTD rejection.
- Billion laughs / entity expansion: completes within a timeout, no OOM.
- Deep nesting > 128: rejected.
- Malformed XML: 013, other sources still analyzed.

**`tests/security/test_paths.py`**

- Manifest path `../outside`, absolute, `C:\...`, `\\server\share`, ADS
  (`file.txt:stream`), reserved names (`CON`, `NUL`), trailing dot/space.
- Symlink/reparse source (skip if creation is not permitted; still test the
  validator directly with a monkeypatched `is_symlink`).
- Casefold collision `A.xml`/`a.xml`.
- Canary outside the bundle: ensure no read and no content in report.
- Output directory inside bundle refused; symlink output target refused.

**`tests/security/test_limits.py`**

- Manifest > 1 MiB; source > cap (monkeypatch smaller cap); total > cap.
- Event/field/line caps: bounded finding/warning, no traceback.
- Deep JSON recursion; huge CSV field; huge JSONL line.
- YAML alias bomb/custom catalog oversized → exit 4, no expansion.

**`tests/security/test_injection.py`**

- Hostname/user/channel/field/alternative containing `<script>alert(1)</script>`,
  `</td><td>`, quotes, backticks, `|`, `\x1b[2J`, bidi controls.
- Analyze; assert HTML has no `<script>`, CSP present, value escaped; console
  has no ANSI; Markdown escapes table syntax.
- CSV formula strings (`=cmd`, `+`, `-`, `@`) are inert in HTML/Markdown.

**`tests/security/test_side_effects.py`**

- Monkeypatch `socket.socket`, `socket.create_connection`, `urllib.request.urlopen`
  to raise; analyze a bundle; assert no call.
- Monkeypatch `subprocess.run`, `subprocess.Popen`, `os.system`, `os.spawn*` to
  raise; analyze; assert no call.
- Unlisted file is ignored (not parsed/not read); use a sentinel.
- `.zip` bundle path → exit 3 with a clear unsupported message.
- Hash mismatch fail-closed; `--allow-unverified` emits 014.

**`tests/security/test_collector_static.py`**

- Scan `collector/LacunaCollect.ps1` for forbidden commands (list in
  `docs/08-security.md` §4.9). Fail with line numbers.
- Confirm no `Invoke-Expression`, `shell=True` in `collect.py`, or dynamic
  script construction.
- Confirm the collector does not write outside `OutputDir` (static `Set-Content`
  / `WriteAllText` paths are under `$OutputDir`/`$sourcesDir`).

**`tests/security/test_fuzz.py`**

- Hypothesis over parser-facing helpers/CLI inputs: random bytes for XML/CSV/
  JSONL, random field names/values. Run ~50 examples per case; assert no
  unhandled exception, only warnings/findings/exit 3/4. Bound runtime.

### 4.2 Performance test

`tests/perf/test_100k_events.py` (marker `slow`):

- Build a 100k-event bundle across Security/System/Sysmon/PowerShell plus 10k
  Prefetch files, using the A0 builder.
- Analyze with fixed `--now`.
- Measure wall time; assert < 10 s on this machine and record actual. Use a hard
  safety bound of 20 s so a slow CI doesn't flake; the report states the actual.
- Measure Python peak with `tracemalloc`; assert < 1 GiB.
- Assert all findings have evidence, output deterministic, no unresolved source.
- Do not commit the generated bundle; use `tmp_path`.

If the machine cannot meet 10 s, report the actual and the profile; do not
silently raise the bound. The supervisor decides.

### 4.3 Golden and determinism

- Verify A3's golden files for `clean_minimal` and `clear_security`.
- Add/keep a determinism test: two runs with the same `--now` are byte-identical;
  shuffled source/event order produces identical report JSON.
- Run on Windows and Linux (CI) and compare outputs; fix path/line-ending/locale
  differences in code, not by normalizing golden files.
- If A3's golden output legitimately changes due to a hardening fix, update the
  golden in this slice and explain why in the report. Never regenerate simply to
  make a failure disappear.

### 4.4 Static audit

Run and record:

```bash
rg -n "xml\.etree|yaml\.load\(|eval\(|exec\(|pickle|shell=True|Invoke-Expression" src collector
rg -n "wevtutil cl|Clear-EventLog|Remove-EventLog|Set-Service|Stop-Service|Restart-Service" collector
rg -n "http://|https://" src/lacuna/report
rg -n "TODO|FIXME|NotImplementedError|pass\s*$" src tests collector
```

- Documentation URLs in finding references are allowed; report assets are not.
- `NotImplementedError` in a shipped path is a defect.
- Record findings and fixes.

### 4.5 Fixes

For each failing security test:

1. Reproduce with the smallest bundle.
2. Fix the root cause in the owning module; if outside your paths, make the
   minimal patch and document it.
3. Add the regression test.
4. Re-run the full security suite and the affected slice tests.
5. Do not weaken limits or escape tests to fit the implementation.

If a defect requires a design change (e.g., a parser must be replaced), stop and
report `BLOCKED` with evidence.

### 4.6 Final gate evidence

Run and paste:

```bash
uv run pytest -q
uv run pytest tests/security -q
uv run pytest -q -m slow
uv run pytest tests/integration/golden -q
uv run ruff check .
uv run mypy src
```

Include the perf number, peak memory, golden hashes, and a security test → result
table.

---

## 5. Acceptance (G3)

- Full suite green on Windows and Linux.
- All security tests pass, including no-network/no-shell and HTML injection.
- Performance within the stated bound or a documented, supervisor-approved
  exception.
- Golden byte-stability across two runs.
- No unresolved critical/high issue in your own review.
- No new dependency.
- No feature additions.

---

## 6. Pitfalls

- Do not test only helpers; run the CLI end-to-end so escaping/writes are
  exercised.
- Do not let Hypothesis generate unbounded data; set deadlines/sizes.
- Do not use `pytest.raises` without asserting the message/exit code; a bare
  exception is not proof.
- Do not turn a security failure into a skip unless the OS genuinely cannot
  support the test; document the skip.
- Do not use real evidence or the developer's home directory.
- Do not regenerate golden files without inspecting the diff.
- Do not "fix" HTML injection by removing evidence from the report; escape it.
- Do not add `psutil`, `requests`, or a JS runtime.
- Do not change the report schema to make a test pass.

---

## 7. Report

`reports/A5.md`:

- test → threat → result table,
- fixes (file/line/why) and regression tests,
- perf time/memory, hardware/OS,
- golden hashes and determinism evidence,
- static audit results,
- skipped tests and why,
- residual risks.

Commit on `agent/A5-hardening`.

---

## 8. Launch prompt

```text
You are A5, the hardening agent for Lacuna, an offline Windows DFIR evidence-trust
analyzer. Work in this repository.

Read, in order: AGENTS.md, docs/08-security.md, docs/07-testing.md,
docs/03-architecture.md, docs/05-findings.md, docs/11-risks.md,
agents/A5-hardening.md, reports/TEMPLATE.md, STATE.md, and reports/A0-A4.
Confirm G2 is PASS.

You own tests/security/**, tests/perf/**, tests/integration/golden/**,
src/lacuna/security/**, and reports/A5.md. You may make minimal fixes outside
those paths only for security/resource defects, listed line-by-line in your
report. Do not change public signatures, schemas, finding IDs, CLI behavior, or
add dependencies. Do not weaken tests to pass.

Implement the security suite, performance test, golden/determinism checks, and
static audit from agents/A5-hardening.md. Fix root causes, add regression tests,
and run the G3 acceptance commands after your last edit. Write reports/A5.md
using reports/TEMPLATE.md with verbatim commands and real output. Commit on
branch agent/A5-hardening. Do not mark the gate PASS.

If a defect requires a design or contract change, stop and report BLOCKED with
the smallest reproducer and a proposed fix. Do not hide a failure behind a skip.
```
