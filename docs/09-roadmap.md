# 09 — Roadmap, Waves, and Gates

**Status:** frozen for v0.1. The human supervisor runs the gates; agents do not.

---

## 1. v0.1 objective

Ship a usable, offline evidence-trust analyzer for Windows DFIR bundles:

- 7 source kinds, 14 finding types, 10 expectations,
- JSON/Markdown/self-contained HTML reports,
- a read-only PowerShell collector,
- deterministic tests and a security suite,
- documentation that states the limits.

**Not** in v0.1: binary parsers, zip bundles, GUI, database, LLM, Sigma export,
live response, fleet management, claim verification. See §6.

---

## 2. Dependency graph

```mermaid
flowchart LR
    A0[A0 Bootstrap<br/>model + verify + fixtures] --> A1[A1 Ingest<br/>7 parsers]
    A0 --> A2[A2 Analysis<br/>facts + findings + engine]
    A0 --> A4[A4 Collector<br/>PowerShell + wrapper]
    A1 --> A2
    A1 --> A3[A3 Surface<br/>CLI + reports]
    A2 --> A3
    A4 --> A3
    A1 --> A5[A5 Hardening<br/>security + perf + golden]
    A2 --> A5
    A3 --> A5
    A4 --> A5
    A5 --> A6[A6 Release<br/>docs + package]
    A6 --> A7[A7 Review<br/>read-only]
```

A1, A2, and A4 may run in parallel after G0. A3 needs A1 and A2 (it imports the
report model and exercises the engine). A5 needs all implementation slices. A6
needs a green G3. A7 is last.

If parallel work is too risky, run sequentially in the order A0, A1, A2, A4, A3,
A5, A6, A7. Slower, fewer conflicts. See `SUPERVISOR.md`.

---

## 3. Wave plan

### W0 — A0 Bootstrap

**Goal:** a repo that installs, tests, verifies a bundle, and exposes frozen
interfaces.

Deliverables:

- `pyproject.toml` with hatchling, entry point, deps, dev group, package data.
- `.gitignore`, `uv.lock`, `.github/workflows/ci.yml` (Ubuntu/Windows, 3.11/3.13).
- `src/lacuna/__init__.py`, `__main__.py`, `errors.py`, CLI skeleton.
- `model/*` per `docs/03-architecture.md` §6.
- Bundle loader/verifier with path safety and hashing.
- `security/limits.py`, `paths.py`, `safe_xml.py`, `text.py` skeletons.
- `util/{hashing,ids,time}.py`.
- `ingest/base.py`, `registry.py` stubs; `analyze/base.py`; `report/base.py`.
- `tests/fixtures/builders.py` with the API in `docs/07-testing.md` §3.
- `tests/fixtures/bundles/clean_minimal/` and `clear_security/` valid bundles.
- Unit tests for model, bundle, paths, facts, builders, CLI version/verify.

Acceptance (G0):

```bash
uv sync --dev
uv run pytest -q
uv run ruff check .
uv run mypy src
uv run lacuna version
uv run lacuna verify tests/fixtures/bundles/clean_minimal
# tampered copy exits 3
```

**Not allowed:** concrete parsers, analyzers, report writers, collector logic.
Stubs may raise `NotImplementedError` only where the next wave owns them; the
gate must not call them.

---

### W1 — A1 Ingest, A2 Analysis, A4 Collector

#### A1 Ingest

Implement the seven parsers, registry, orchestrator:

- `evtx_xml`, `auditpol_csv`, `channels_json`, `host_json`,
  `file_listing_json`, `reg_text`, `jsonl_events`.
- Encoding/BOM handling, limits, malformed-record warnings.
- Facts per `docs/02-domain.md` §4 and `docs/04-bundle-format.md`.
- Per-source exception boundary; no abort of other sources.
- Tests for happy path, empty, malformed, encoding, limits, security basics.

Acceptance: `uv run pytest tests/unit/ingest -q`; no traceback on malformed
corpus; event/fact counts match fixtures.

#### A2 Analysis

Implement:

- Fact building/inventory: source stats, suppression, activity, window.
- Direct analyzers: 001, 003, 004, 006, 010, 012, 013, 014 (014 on the
  `--allow-unverified` path).
- Expectation engine + catalog (10 expectations) → 002, 005, 007, 008, 009, 011.
- Coverage and source assessment.
- Dedupe, instance IDs, caps, ordering.
- Findings catalog constants/templates.
- Scenario tests for every finding; clean baseline zero high/critical.

Acceptance: `uv run pytest tests/unit/analyze -q`; the matrix in
`docs/07-testing.md` §5 passes; every finding has evidence.

#### A4 Collector

Implement:

- `collector/LacunaCollect.ps1` (PowerShell 5.1, read-only).
- `src/lacuna/collect.py` wrapper.
- Manifest, hashes, host snapshot, channels JSON, auditpol CSV, Prefetch listing,
  targeted reg exports (optional), missing-channel records.
- Dry-run and smoke test; refuse overwrite; output containment.
- `collector/README.md`.

Acceptance: `uv run pytest tests/collector -q` on Windows; dry-run writes
nothing; smoke bundle verifies; manifest hashes match; static destructive-command
check passes.

**G1** after A1+A2+A4:

```bash
uv run pytest tests/unit/ingest tests/unit/analyze -q
uv run pytest tests/collector -q            # Windows
```

---

### W2 — A3 Surface

Implement:

- JSON writer (schema `lacuna.report/1`), Markdown, self-contained HTML.
- CLI: `analyze`, `sources`, `explain`, `catalog`; wire `collect`.
- Console summaries, exit codes, `--now`, `--fail-on`, `--allow-unverified`,
  `--catalog`, limits flags.
- Atomic writes; refuse output inside bundle.
- HTML security: Jinja2 autoescape, CSP, no JS/external assets.
- Golden tests for `clean_minimal` and `clear_security`.
- CLI integration tests for all exit codes.

Acceptance (G2):

```bash
uv run pytest tests/unit/report tests/integration/cli -q
uv run lacuna analyze tests/fixtures/bundles/clear_security -o /tmp/out \
  --format json,md,html --now 2026-11-30T12:00:00Z
```

JSON validates; HTML has no active content; two runs are byte-identical.

---

### W3 — A5 Hardening

Implement:

- Security suite from `docs/08-security.md` §7.
- Performance test (100k events, <10 s, <1 GiB Python peak).
- Golden determinism and cross-platform checks.
- Minimal hardening patches where tests expose gaps.
- Final full gate.

Acceptance (G3):

```bash
uv run pytest -q
uv run pytest -q -m slow
uv run pytest tests/security tests/integration/golden -q
```

No unresolved critical/high issue in A5's own review.

---

### W4 — A6 Release

Implement:

- README with real quickstart, screenshots? (no screenshots unless generated from
  the HTML report; optional), architecture summary, limitations, threat model.
- `LICENSE` (Apache-2.0), `CHANGELOG.md`, `SECURITY.md`,
  `docs/user-guide.md`, `docs/design-notes.md`.
- Packaging: wheel includes catalog/templates; fresh-install test.
- No real data, no absolute paths, no secrets.

Acceptance (G4):

```bash
uv build
# fresh venv install, lacuna --help, analyze a fixture
```

---

### W5 — A7 Review

Read-only review:

- Re-run gates independently.
- Check every finding against evidence and alternatives.
- Attempt adversarial bundles (path traversal, XXE, HTML injection, oversized).
- Review collector for destructive commands and containment.
- Check report language for overclaiming.
- Verify docs match CLI.
- Produce `reports/review.md` with severity-ranked issues.

Acceptance (G5):

- No open critical/high issue.
- Medium issues fixed and re-verified or accepted in `docs/11-risks.md`.
- Final full gate green after the last fix.

---

## 4. Gate summary

| Gate | After | Must pass |
|---|---|---|
| G0 | A0 | Install, tests, ruff, mypy, version, verify clean/tampered, frozen interfaces |
| G1 | A1, A2, A4 | Parser/analyzer/collector tests, clean baseline, every finding scenario |
| G2 | A3 | CLI/report tests, JSON schema, HTML security, determinism |
| G3 | A5 | Full suite, security, perf, golden |
| G4 | A6 | Fresh install, build, docs, no PII |
| G5 | A7 | Review issues closed, final gate green |

Exact commands and evidence requirements: `STATE.md` and `SUPERVISOR.md`.
Examples use `/tmp`; on Windows use `$env:TEMP` and the venv `Scripts/` path.

---

## 5. Release criteria (v0.1.0)

- G0–G5 `PASS`.
- All 7 source kinds and 14 finding types implemented and tested.
- Clean fixture: zero high/critical findings.
- `clear_security`: critical 001 with evidence; no duplicate 005 for the same
  channel.
- Every finding has ≥1 evidence ref and ≥1 alternative when one exists.
- HTML contains no `<script>`, no external assets, CSP present.
- Collector is read-only and refuses overwrite.
- `uv build` produces a wheel that installs in a fresh venv.
- README commands work verbatim.
- License present; no real evidence/secrets committed.
- Known limitations documented.

Tag `v0.1.0` only after G5. Do not push unless the owner asks.

---

## 6. Post-v0.1 backlog

| Version | Item | Value | Why later |
|---|---|---|---|
| v0.2 | Zip bundles + signed manifest | Easier sharing, tamper evidence | Signing/key management is its own design |
| v0.2 | EVTX binary parser | No XML export step | Dependency and fixture complexity |
| v0.2 | EvtxECmd CSV compatibility | Meet analysts where they are | Schema variability |
| v0.2 | Diff mode (two bundles) | Before/after trust changes | Needs stable report model |
| v0.2 | Redaction profiles | Privacy-safe sharing | Policy design |
| v0.2 | Custom catalog docs/validation | Extensibility | Needs stable DSL |
| v0.3 | Prefetch content parser | Stronger execution evidence | Binary format, compression |
| v0.3 | USN/$MFT metadata | Deletion/timestomp coverage | Binary parsers, test data |
| v0.3 | Static timeline view | Analyst UX | HTML/JS constraint |
| v0.3 | Claim verification adapter | Connect to CAFE-style workflows | Research integration |
| v0.3 | ATT&CK coverage export | Reporting | Mapping maintenance |
| v0.4 | Multi-host readiness | Fleet view | Architecture change |
| v0.4 | Linux/macOS collectors | Cross-platform | New artifacts/parsers |
| v0.4 | IR platform JSON/STIX export | Integration | Schema mapping |
| Long term | Open evidence-trust manifest | Standardization | Community adoption |

**Rejected for now:** hosted SaaS, LLM-generated narratives, offensive testing,
live response, automatic containment, legal admissibility certification.

---

## 7. Risk checkpoints

At each gate, ask:

1. Did any finding fire without a witness/evidence? (quality)
2. Did a clean fixture produce high/critical? (false positive)
3. Did a malformed input crash the process? (robustness)
4. Did a report contain unescaped content or analyst/bundle absolute paths?
   (security/privacy; host evidence paths are allowed)
5. Did the collector write outside its output or change the host? (safety)
6. Did an agent change a frozen contract or a doc? (governance)
7. Is the output still deterministic? (reproducibility)
8. Does the language claim more than the evidence? (integrity)

If any answer is bad, stop and fix before the next wave.
