# A7 — Independent Review (Read-Only)

**Wave:** W5 (after G4 `PASS`)
**Gate:** G5 (supervisor-run)
**Owns:** `reports/review.md` only.
**Must not:** edit code, tests, docs, contracts, `STATE.md`, or any file other
than the review report.

---

## 1. Read first

1. `AGENTS.md`
2. `docs/02-domain.md`, `docs/05-findings.md`
3. `docs/03-architecture.md`, `docs/04-bundle-format.md`
4. `docs/06-cli-ux.md`, `docs/07-testing.md`, `docs/08-security.md`
5. `docs/11-risks.md`
6. `reports/A0.md` … `reports/A6.md`
7. `STATE.md` (G4 must be `PASS`)

G4 must be `PASS`. If it is not, report `BLOCKED`; do not review a half-built
surface.

---

## 2. Objective

Independently verify that:

- the implementation matches the frozen contracts,
- findings are justified by evidence and are conservative,
- the tool is safe on hostile input and does not modify the host,
- the CLI/report behavior matches the docs,
- the tests actually prove what they claim,
- the docs state the limitations honestly,
- no v0.2 feature or false claim slipped in.

You are the adversary of the implementation. Do not trust reports; rerun.

---

## 3. Method

### 3.1 Gates first

Run independently:

```bash
uv sync --dev
uv run pytest -q
uv run pytest tests/security -q
uv run pytest -q -m slow
uv run pytest tests/integration/golden -q
uv run ruff check .
uv run mypy src
uv run lacuna version
uv run lacuna verify tests/fixtures/bundles/clean_minimal
```

Record exact commands/results. A green report from A5 is not evidence.

### 3.2 Contract audit

- Compare `src/lacuna/model/**`, `ingest/base.py`, `analyze/base.py`,
  `report/base.py`, `cli.py` with `docs/03-architecture.md` §6.
- List every signature/schema/ID/Exit-code divergence, even small ones.
- Check `docs/04-bundle-format.md` validation rules against
  `security/paths.py`, `load_bundle`, and the parsers.
- Check `docs/05-findings.md` IDs/titles/severities/confidence against
  `findings_catalog.py` and actual output.
- Check `docs/06-cli-ux.md` commands/flags/exits against `--help` and behavior.

### 3.3 Finding audit

For each of the 14 finding types:

- Build/obtain a fixture that triggers it.
- Verify the evidence refs point to the actual cause.
- Verify the confidence/severity follow the rubric.
- Verify alternatives are plausible and included.
- Verify the language does not assert compromise/intent.
- Verify the clean/indeterminate counterpart does not fire.
- Verify `LAC-EV-005` is skipped when 001/003 explains the span; 007/008 are
  indeterminate when the source is suppressed.
- Verify every finding has ≥1 evidence ref and no finding is unsupported.

Sample independently; do not just re-run the agent's tests. Craft at least three
new bundles in a temp directory for edge cases.

### 3.4 Adversarial checks

Use a disposable temp directory. Do not use real evidence.

- XXE/entity/deep XML.
- Path traversal/symlink/case collision.
- Oversized source/field/line.
- HTML injection in host/user/fields; open the HTML and inspect source.
- ANSI injection in console.
- Hash mismatch fail-closed; `--allow-unverified`.
- Unlisted file ignored.
- No network/no child process during analysis.
- Output inside bundle refused.
- `.zip` unsupported.
- YAML alias bomb/custom catalog.
- Collector static scan for destructive commands; dry-run writes nothing;
  smoke bundle verifies (Windows).

### 3.5 Determinism and reproduction

- Analyze the same bundle twice with the same `--now`; compare bytes.
- Shuffle source/event order (if a fixture can be rebuilt); compare findings.
- Verify `report.json` has no analyst/bundle absolute paths or usernames from
  the developer; host-internal evidence paths are allowed.
- Verify the report's method/limits/catalog hash.
- Verify `explain` reproduces the same finding from the report.

### 3.6 Docs and scope

- README commands work verbatim.
- User guide matches the actual trust states/exit codes/limitations.
- No v0.1 claim of binary parsing, zip, GUI, LLM, signing, redaction, or claim
  verification.
- No "compromised/malicious/attacker" conclusions.
- Known limitations are present and honest.
- No real data, secrets, or absolute local paths in the repo.

### 3.7 Code quality

- Read the security-sensitive paths: `security/paths.py`, `safe_xml.py`,
  `load_bundle`, `ingest/orchestrator.py`, `report/html.py`,
  `collector/LacunaCollect.ps1`.
- Look for:
  - unhandled exceptions on malformed input,
  - `eval`/`exec`/`pickle`/`shell=True`/`Invoke-Expression`,
  - path joins without containment,
  - unbounded reads/loops,
  - raw HTML/`|safe`,
  - analyst/bundle absolute paths in reports (host evidence paths are allowed),
  - wall-clock reads in analyzers/renderers,
  - findings without evidence,
  - dead code/TODO/placeholders,
  - tests that assert only "no exception" or duplicate implementation.

---

## 4. Review report

`reports/review.md`:

```text
# Lacuna v0.1 — Independent Review

Verdict: PASS | PASS_WITH_MEDIUM | FAIL
Date/commit:
Reviewer:

## Gate results
| Command | Result | Evidence |

## Contract compliance
| Contract | Status | Evidence |

## Finding audit
| Finding | Trigger verified | Evidence correct | Severity/confidence | Language | Counter-case |

## Security review
| Threat | Test/attempt | Result | Notes |

## Issues
### [CRITICAL|HIGH|MEDIUM|LOW] ISSUE-001 — title
- Evidence (command/output/file:line):
- Why it matters:
- Recommendation:
- Owner:
- Status: open/fixed/accepted

## Claims checked
| Claim (from README/report) | Method | Result |

## Residual risks / limitations
...

## Verdict rationale
...
```

Rules:

- Every issue needs a reproducer/command/output or a file:line reference.
- Do not list style preferences as issues unless they affect correctness/security.
- Separate confirmed defects from questions.
- Do not fix anything; recommend the owner (A1/A2/A3/A4/A5/A6).
- Do not mark the gate `PASS`; the supervisor does.

---

## 5. Acceptance (G5)

- No open `critical`/`high` issue.
- Every `medium` issue is fixed and re-verified or explicitly accepted by the
  supervisor in `docs/11-risks.md`.
- Final full gate is green after the last fix.
- Verdict and evidence are in `reports/review.md`.

If a critical/high issue is found, the supervisor routes it to the owning agent,
then asks A7 (or a fresh reviewer) to re-verify. Do not close it based on a code
change alone; rerun the reproducer.

---

## 6. Pitfalls

- Do not review only the happy path.
- Do not trust agent-authored tests; read them for tautologies.
- Do not accept "works on my machine" without the command.
- Do not use real logs or personal data.
- Do not open hostile HTML in a browser with network access; inspect the source
  or use an offline environment.
- Do not skip the collector because you are not on Windows; review the script and
  document the platform limitation.
- Do not propose v0.2 features as release blockers unless they are required by
  the v0.1 contract.
- Do not edit files to "prove" a fix.

---

## 7. Launch prompt

```text
You are A7, the independent reviewer for Lacuna v0.1, an offline Windows DFIR
evidence-trust analyzer. You are read-only and adversarial. Work in this
repository.

Read: AGENTS.md, docs/02-domain.md, docs/05-findings.md,
docs/03-architecture.md, docs/04-bundle-format.md, docs/06-cli-ux.md,
docs/07-testing.md, docs/08-security.md, docs/11-risks.md,
agents/A7-review.md, reports/A0-A6, and STATE.md. Confirm G4 is PASS.

You own only reports/review.md. Do not edit code, tests, docs, contracts,
STATE.md, or any other file. Do not mark the gate PASS.

Run the gates yourself; do not trust the agent reports. Audit contracts, every
finding type, hostile inputs, determinism, collector safety, CLI/report behavior,
docs/limitations, and scope. Craft at least three new adversarial bundles in a
temp directory. Write reports/review.md with severity-ranked issues, exact
evidence (command/output or file:line), recommendations, and a verdict. If you
find critical/high issues, report them; do not fix them.

If G4 is not PASS, stop and report BLOCKED. Do not use real evidence or network
access for hostile inputs.
```
