# A6 — Release Surface: Docs, License, Packaging

**Wave:** W4 (after G3 `PASS`)
**Gate:** G4 (supervisor-run)
**Owns:** README, LICENSE, CHANGELOG, user guide, design notes, packaging fixes.
**Must not:** change analysis behavior, finding IDs, schemas, or CLI semantics.

---

## 1. Read first

1. `AGENTS.md`
2. `docs/01-product.md`, `docs/09-roadmap.md`, `docs/11-risks.md`
3. `docs/06-cli-ux.md`
4. All `reports/A0.md` … `reports/A5.md`
5. `STATE.md` (G3 must be `PASS`)
6. The actual CLI (`uv run lacuna --help`) and a generated report

G3 must be `PASS`. Document what exists, not what was planned.

---

## 2. Objective

Make the project usable and honest for a new analyst:

- a README that installs and runs in minutes,
- a user guide that explains trust states and limitations,
- design notes that let another engineer extend it,
- a correct license and changelog,
- a wheel that installs in a fresh environment and includes the collector script
  and templates.

No marketing. No claims beyond the evidence.

---

## 3. Ownership

```text
README.md
LICENSE
CHANGELOG.md
SECURITY.md
docs/user-guide.md
docs/design-notes.md
pyproject.toml          # packaging/data only; no behavior changes
reports/A6.md
```

You may add small assets if genuinely useful (e.g., a text screenshot), but no
binary screenshots of real evidence. Do not edit the spec docs `docs/00`–`docs/12`,
`AGENTS.md`, `SUPERVISOR.md`, `STATE.md`, source code, tests, or collector logic.

If a README command fails because of a code bug, report it; do not paper over it
with a different command.

---

## 4. Deliverables

### 4.1 README

Rewrite `README.md` with:

- Name/tagline and one-paragraph problem statement.
- **Status:** v0.1.0, with the exact scope (7 source kinds, 14 findings, 3
  reports, read-only collector).
- Install: `uv sync --dev` for development; `uv build`/wheel for users; Python
  requirement; Windows collector requirement.
- Quickstart:
  1. `uv run lacuna verify <bundle>`
  2. `uv run lacuna analyze <bundle> -o out --now <iso>`
  3. open `out/report.html`, run `lacuna explain`.
  4. `lacuna collect` example (Windows).
- What the report answers and what it does not.
- Source kinds and bundle format (short; link to docs/04).
- Trust states and coverage states (short table).
- Limitations (link docs/11; summarize the top 5).
- Security/privacy: offline, read-only, no telemetry, PII in reports, no
  signature, no admissibility claim.
- Authorization: only use on hosts you own/are authorized to examine.
- Development: tests, ruff, mypy, collector smoke.
- Documentation index and license.

Commands must be copy-pasteable and verified. Do not include absolute paths,
personal usernames, or a real hostname.

### 4.2 User guide

`docs/user-guide.md`:

- Who it is for and the three questions it answers.
- Install and prerequisites.
- Collecting a bundle (Windows): elevation, channels, window, partial collection,
  dry-run, what is not collected.
- Verifying and analyzing; exit codes; `--fail-on`; `--allow-unverified`.
- Reading the report: summary, findings, source inventory, expectations,
  coverage, method.
- Interpreting trust states, severity, confidence, and `indeterminate`.
- Common workflows: cleared Security log, missing 4688, Sysmon stopped, audit
  policy change, missing source.
- Troubleshooting: PowerShell execution policy, access denied, channel not
  found, huge logs, locale/encoding, hash mismatch.
- Privacy and handling of reports.
- Limitations and non-goals.

Every example uses synthetic `WS-01` data.

### 4.3 Design notes

`docs/design-notes.md`:

- Architecture in one page (link docs/03).
- Data flow: verify → ingest → facts → expectations/direct analyzers → report.
- Why categorical trust, why text exports, why offline/deterministic.
- Frozen interface philosophy and extension points (new parser, expectation,
  finding, report format).
- Testing strategy and the scenario matrix.
- Security model summary (link docs/08).
- Decisions that are deliberately deferred (link docs/10).
- How to add a new source kind or finding safely.

Do not duplicate the full specs; point to them.

### 4.4 License and changelog

- `LICENSE`: full Apache-2.0 text, copyright line without a personal name unless
  the owner provides one (`Copyright 2026 Lacuna contributors` is acceptable).
- `CHANGELOG.md`: `0.1.0` with Added/Changed/Security/Limitations sections.
  Mention the 7 source kinds, 14 findings, 10 expectations, 3 reports, collector,
  tests; note the limitations (no binary parsing, no signing, no redaction).
- `SECURITY.md`: report vulnerabilities through the repository's private
  security advisory, not a public issue; include version, minimal bundle,
  command, and impact; allow 90 days before disclosure; no bug bounty implied;
  mention the analyzer is safe for untrusted bundles but should be run in a
  disposable environment for hostile input.

### 4.5 Packaging

- Add the collector script to the wheel via hatchling `force-include`:
  `collector/LacunaCollect.ps1` → `lacuna/collector/LacunaCollect.ps1`.
- Ensure `catalog/expectations.yaml` and `report/templates/report.html.j2` are
  package data.
- Ensure `collect.py` can locate the packaged script.
- `uv build`; inspect the wheel contents (`unzip -l` or Python `zipfile`).
- Fresh venv:
  - install the wheel,
  - `lacuna --help`,
  - `lacuna version`,
  - `lacuna analyze <fixture> -o <tmp> --now ...`,
  - `lacuna collect --dry-run` (Windows) or non-Windows message.
- README commands match the installed CLI.

No new dependencies. No behavior changes. If packaging requires a small source
change (path resolution), make it minimal and report it; do not change analysis.

---

## 5. Accuracy checks

Before writing:

- Read the actual `--help` output for every command.
- Run every README command in a clean shell; fix the docs, not the evidence.
- Compare documented finding IDs/states with `lacuna catalog --json`.
- Check that the HTML report has no network assets and states its limitations.
- Grep for:
  - absolute paths (`C:\Users\`, `/home/`),
  - real usernames/hostnames,
  - `TODO`, `TBD`, "coming soon", "MVP",
  - claims like "detects all anti-forensics", "proves compromise",
  - "guaranteed", "court-admissible".
- Ensure the status is honest: v0.1.0, not "production-ready".

---

## 6. Acceptance (G4)

```bash
uv sync --dev
uv run pytest -q
uv run ruff check .
uv run mypy src
uv build
python -m venv /tmp/lacuna-venv
/tmp/lacuna-venv/bin/pip install dist/*.whl
/tmp/lacuna-venv/bin/lacuna --help
/tmp/lacuna-venv/bin/lacuna version
/tmp/lacuna-venv/bin/lacuna analyze tests/fixtures/bundles/clear_security \
  -o /tmp/lacuna-release --now 2026-11-30T12:00:00Z
```

On Windows, use `$env:TEMP` and the venv `Scripts/` paths. Verify the wheel
contains the collector script, catalog, and template. Run the README quickstart
exactly.

Pass criteria:

- Fresh install works.
- README commands match reality.
- Wheel data present.
- No real data, secrets, absolute paths, or overclaims.
- License/changelog present.
- No code behavior changes beyond minimal packaging/path fixes (reported).

---

## 7. Pitfalls

- Do not document planned features as implemented.
- Do not include a screenshot with real evidence; use the synthetic fixture or
  omit screenshots.
- Do not claim legal admissibility, complete anti-forensics coverage, or
  compromise detection.
- Do not add a "roadmap" that implies committed dates.
- Do not change finding IDs/titles to make docs prettier.
- Do not edit the spec docs; add user-facing docs separately.
- Do not commit `dist/` or `.venv/`.
- Do not copy a full Apache license from memory; use the canonical text.

---

## 8. Report

`reports/A6.md`:

- README command → observed output table,
- wheel contents (collector/catalog/template),
- fresh-install evidence,
- docs added/changed,
- packaging changes,
- any limitations that remain,
- no-PII/no-overclaim grep results.

Commit on `agent/A6-release`.

---

## 9. Launch prompt

```text
You are A6, the release agent for Lacuna, an offline Windows DFIR evidence-trust
analyzer. Work in this repository.

Read, in order: AGENTS.md, docs/01-product.md, docs/09-roadmap.md,
docs/11-risks.md, docs/06-cli-ux.md, agents/A6-release.md, reports/TEMPLATE.md,
reports/A0-A5, STATE.md, and the actual CLI help/report. Confirm G3 is PASS.

You own README.md, LICENSE, CHANGELOG.md, SECURITY.md, docs/user-guide.md,
docs/design-notes.md, packaging-only changes to pyproject.toml, and reports/A6.md.
Do not edit src/**, tests/**, collector logic, docs/00-12, AGENTS.md,
SUPERVISOR.md, or STATE.md.

Rewrite the README, write the user guide and design notes, add Apache-2.0 and a
changelog, and package the collector/catalog/template into the wheel. Verify a
fresh install and every README command. Document only what exists; state the
limitations and privacy/authorization requirements. Run the G4 acceptance
commands after your last edit. Write reports/A6.md using reports/TEMPLATE.md with
verbatim commands and real output. Commit on branch agent/A6-release. Do not mark
the gate PASS.

If a command or behavior is broken, report it with the exact failure; do not
change analysis behavior or document around it.
```
