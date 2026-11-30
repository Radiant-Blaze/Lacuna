# A2 — Analysis Engine, Expectations, and Findings

**Wave:** W1 (after G0; final gate after A1 is merged)
**Gate:** G1 (with A1/A4; supervisor-run)
**Owns:** facts/inventory, analyzers, expectation engine and catalog, coverage,
engine orchestration, finding definitions/metadata, analysis tests.
**Must not:** parse source files, render reports, implement CLI commands, or run
collector code.

---

## 1. Read first

1. `AGENTS.md`
2. `docs/02-domain.md` (all rules)
3. `docs/05-findings.md` (all finding IDs/templates)
4. `docs/03-architecture.md` §6.7, §6.9, §6.10
5. `docs/04-bundle-format.md` (facts available from parsers)
6. `docs/07-testing.md` §5 (scenario matrix)
7. `docs/08-security.md` §4.6
8. `agents/A0-bootstrap.md`, `STATE.md`

G0 must be `PASS`. You may start before A1 is merged by using the fixture
builder and constructing `IngestedBundle` objects directly; the G1 gate runs
after A1 is merged and real parser output is available.

---

## 2. Objective

Turn parsed evidence into a deterministic, evidence-linked trust assessment:

- build source/activity/config facts,
- evaluate the 10 expectations,
- emit the 14 finding types,
- assess source trust and capability coverage,
- dedupe, assign instance IDs, and assemble `AnalysisReport`.

No finding without evidence. No finding from absence without a witness or a
configuration expectation. No wall-clock reads. No I/O except the catalog.

---

## 3. Ownership

```text
src/lacuna/analyze/__init__.py
src/lacuna/analyze/findings_catalog.py
src/lacuna/analyze/facts.py
src/lacuna/analyze/inventory.py
src/lacuna/analyze/integrity.py
src/lacuna/analyze/expectations.py
src/lacuna/analyze/corroboration.py
src/lacuna/analyze/coverage.py
src/lacuna/analyze/engine.py
src/lacuna/catalog/expectations.yaml
tests/unit/analyze/**
tests/fixtures/analyze/**
reports/A2.md
```

Do not edit `analyze/base.py`, `model/**`, `ingest/**`, `report/**`, `cli.py`,
`tests/fixtures/builders.py`, docs, or `STATE.md`. If a fact is missing, report
it; do not add parser logic here.

---

## 4. Deliverables

### 4.1 Finding catalog metadata

`findings_catalog.py`:

- `FINDING_DEFS`: ordered mapping of the 14 IDs to a frozen definition:
  `id`, `title`, `category`, `default_severity`, `default_confidence`,
  `attack`, `references`, `summary_hint`.
- Exact IDs/titles/categories from `docs/05-findings.md` §4.
- No logic; data only. A3 uses this for `lacuna catalog`.

### 4.2 Fact building and inventory

`facts.py` / `inventory.py`:

- Resolve the window (`explicit` or inferred) per `docs/02-domain.md` §5.1.
- Source stats and span.
- Suppression facts:
  - `source.<id>.suppressed` and `.suppression_reason` from 1102/104/1100/
    6006/7036/Sysmon 4/channel disabled, per source/channel.
  - A clear event suppresses only its channel; 002 degrades Security but does
    not set `suppressed`.
- Activity facts exactly as `docs/02-domain.md` §4.4.
- Config facts are already parser facts; do not recompute with different
  semantics.
- Derived facts priority 100; record provenance `derived:inventory`.
- Add `bundle.verified`, `bundle.sources_total`, `bundle.window_explicit`,
  `window.*`.
- Zero-event source handling per `docs/02-domain.md` §3.3.
- Canonical source IDs: look up `evtx-security`, `evtx-system`, etc. exactly as
  defined in `docs/02-domain.md` §4.5. Do not guess aliases from filenames. If a
  canonical source is absent, the relevant expectation is `indeterminate` and
  `LAC-EV-011` explains the collection gap.

### 4.3 Direct analyzers

Implement the direct findings per `docs/05-findings.md`:

- `LAC-EV-001` clear (1102; 104 best-effort channel)
- `LAC-EV-003` Event Log service interruption
- `LAC-EV-004` unexplained gap (algorithm in domain §6)
- `LAC-EV-006` timestamp vs collection time
- `LAC-EV-010` execution disagreement (domain §8)
- `LAC-EV-012` channel readiness
- `LAC-EV-013` parse failure (consume parser warnings/stats; do not parse again)
- `LAC-EV-014` integrity failure from `bundle.integrity_errors` when
  `bundle.verified` is false; do not also emit `LAC-EV-011` for the same
  integrity-failed source
- supplemental `LAC-EV-011` for a configured-but-absent/empty Sysmon source
  (service running, 4688 executions present, no `collection.missing` entry,
  channel not disabled); do not duplicate the expectation-driven 011 for
  Security/System/config

Rules:

- Every finding has ≥1 `EvidenceRef`; raise `AnalysisError` if a draft has none.
- `LAC-EV-005` must not be emitted for a channel suppressed by 001/003.
- `LAC-EV-007` requires Security to be present and not suppressed; if Security
  is absent, the expectation is indeterminate and `011` explains the collection
  gap. `LAC-EV-008` may fire when the PowerShell channel source is absent while
  logging is enabled and invocations exist (`missing_source: unsatisfied`).
- Gap detection requires another continuity source's witness event; no
  idle-host gaps.
- 001/003/009 and suppression facts must be consistent. If A2 emits 009 from an
  expectation, update the source assessment reason accordingly.

### 4.4 Expectation engine and catalog

`expectations.py` + `catalog/expectations.yaml`:

- Implement the DSL in `docs/02-domain.md` §7:
  - `kind`: `event_presence`, `fact_check`, `source_presence`
  - `applies_when.all` with operators
  - `expect.any_of` (events or facts), `expect.all_of` (facts),
    `expect.sources` (canonical IDs), or `expect.kinds` (source kinds)
  - `value_fact` + `offset_seconds`
  - statuses `satisfied`, `unsatisfied`, `indeterminate`, `not_applicable`
  - suppressed expected source → `indeterminate`
  - missing channel source follows `missing_source` (default `indeterminate`;
    `unsatisfied` for the PowerShell expectations so 008 can fire). A missing
    Sysmon source is handled by supplemental 011, not 009.
  - expected source with zero usable events and `parse_errors > 0` → 
    `indeterminate`; 013 explains it (do not emit 007/008)
- Load with `yaml.safe_load`, size cap, strict schema/unknown-key validation,
  catalog SHA-256.
- Implement exactly 10 expectations from `docs/02-domain.md` §7.2.
- Emit findings only on `unsatisfied`, mapped per `docs/05-findings.md` §5.
- Apply finding-specific severity escalation (005 to high at ≥24 h missing span;
  009 to high when Sysmon stopped); catalog severity is the floor.
- `on_unsatisfied.finding: null` is allowed (none in v0.1).
- Unknown operator/finding reference → `AnalysisError` (catalog defect).

**A2 → A3 interface (required):** expose a public
`load_catalog(path: Path | None = None)` from `analyze/expectations.py` that
returns an object with `.version: str`, `.sha256: str`, and `.expectations`
(an iterable whose items expose `.id`, `.kind`, `.title`, `.finding`). A3's
`lacuna catalog` command depends on this. Document the exact field names in
`reports/A2.md`; do not require A3 to import private internals or re-parse the
YAML with different rules.

### 4.5 Coverage and source assessment

- Source states from facts + finding trust effects, precedence per domain §3.2.
- Reasons use stable codes from `docs/05-findings.md` §6.1.
- Coverage capabilities in fixed order:
  `process_execution`, `powershell_execution`, `logon_activity`,
  `service_installation`, `log_integrity`, `file_creation`.
- `observed`/`partial`/`blind`/`not_collected` per domain §5.3.
- `limits` = finding instance IDs that explain the state.
- Zero-event sources with no host activity: `trusted` + `no_events_in_window`;
  with host activity: `degraded` + `no_events_with_host_activity`.

### 4.6 Engine

`analyze_bundle(bundle, ingested, *, options) -> AnalysisReport`:

1. Validate options; resolve window.
2. Filter out sources with integrity issues; mark them unavailable; emit 014.
3. Build facts/index.
4. Run direct analyzers.
5. Evaluate expectations.
6. Build source assessments and coverage.
7. Dedupe/assign instance IDs/cap/sort.
8. Build summary/top judgments/method/warnings.
9. Return `AnalysisReport`.

Dedupe:

- key `(finding_id, dedupe_key)`; merge evidence; max severity/confidence;
  earliest evidence.
- per-type cap 50; global 500.
- instance ID per `docs/05-findings.md` §3.
- deterministic ordering per architecture §7.

No I/O except catalog. `options.now_utc` is the only time source. If the catalog
is invalid, raise `AnalysisError`; do not silently fall back.

### 4.7 Tests

Use the A0 builder and the scenario matrix in `docs/07-testing.md` §5. Required:

- Each of the 14 finding IDs has a positive scenario with expected
  severity/confidence and a negative/indeterminate scenario.
- Builder-generated baseline (`make_clean_bundle`): zero high/critical.
- All 10 expectations: satisfied, unsatisfied, indeterminate, not_applicable.
- Gap boundaries: <10 events, exactly 6 h, median factor, witness missing,
  suppression at edge.
- Retention/end slack boundaries; suppressed source skip.
- 001 vs 005 dedupe/skip; 001 vs 007 indeterminate.
- 002 from 4719 removal vs current-state readiness; add-only 4719 does not fire.
- 003 normal shutdown (low/medium) vs gap (high).
- 006 300 s boundary, >1 h severity, per-source aggregation; clock-anomalous
  events are excluded from activity/gap/retention calculations.
- 010 tolerance boundary, 3 unmatched threshold, audit precondition, and the
  zero-4688 case (must not fire; 007 handles it).
- 012 disabled vs undersized; 013 partial vs zero; 014 allow-unverified.
- Dedupe/merge, cap, instance ID stability under shuffled input.
- Every finding has evidence; no `high`/`critical` on clean.
- Determinism: same input + options → identical report model.

Use synthetic fixtures only. Do not commit real data.

---

## 5. Acceptance (G1 analysis portion)

```bash
uv run pytest tests/unit/analyze -q
uv run ruff check src/lacuna/analyze src/lacuna/catalog
uv run mypy src/lacuna/analyze
```

Also run a small integration script/test that:

- builds the baseline with `make_clean_bundle`,
- ingests it with A1's orchestrator (after merge),
- runs `analyze_bundle`,
- asserts zero high/critical,
- runs it twice and asserts identical finding IDs.

Paste the scenario coverage table (finding → tests) in `reports/A2.md`.

---

## 6. Pitfalls

- Do not emit `007` when Security is absent/suppressed; `011`/indeterminate
  explains it. `008` may fire when the PowerShell channel is absent but logging
  was enabled, because the absence itself is the gap.
- Do not let a clear event produce both 001 and 005.
- Do not use findings as inputs to other findings in a way that creates order
  dependence; build facts first, then analyzers.
- Do not compute "trust score".
- Do not read the wall clock; use `options.now_utc`.
- Do not parse raw files; use `IngestedBundle`.
- Do not add fact keys not in the domain doc; if needed, report a contract
  proposal.
- Do not emit absence findings at `high` confidence; follow the rubric.
- Do not let `on_unsatisfied` reference a finding ID not in the catalog.
- Do not swallow catalog errors; exit 4 is correct.
- Do not overfit to the clean fixture; test malformed/indeterminate paths.

---

## 7. Report and handoff

`reports/A2.md`:

- finding → trigger → test table,
- expectation → status → test table,
- scenario matrix results,
- fact keys emitted,
- clean baseline output,
- deviations/limitations,
- notes for A3 about report model fields.

Commit on `agent/A2-analysis`.

---

## 8. Launch prompt

```text
You are A2, the analysis agent for Lacuna, an offline Windows DFIR evidence-trust
analyzer. Work in this repository.

Read, in order: AGENTS.md, docs/02-domain.md, docs/05-findings.md,
docs/03-architecture.md, docs/04-bundle-format.md, docs/07-testing.md,
docs/08-security.md, agents/A2-analysis.md, reports/TEMPLATE.md, STATE.md.
Confirm G0 is PASS before starting.

You own only src/lacuna/analyze/** (except base.py), src/lacuna/catalog/**,
tests/unit/analyze/**, tests/fixtures/analyze/**, and reports/A2.md. Do not edit
model/**, ingest/**, report/**, cli.py, tests/fixtures/builders.py, docs/**, or
STATE.md.

Implement fact building, the 8 direct findings, the 10-expectation engine and
catalog, corroboration, coverage, source assessment, and the deterministic
engine exactly to docs/02-domain.md and docs/05-findings.md. Every finding must
have evidence and explicit alternatives; absence findings must be conservative.
Run the G1 analysis acceptance commands after your last edit. Write
reports/A2.md using reports/TEMPLATE.md with verbatim commands and real output.
Commit on branch agent/A2-analysis. Do not mark the gate PASS.

If A1 is not merged, build IngestedBundle fixtures directly; the final gate runs
after A1. If a contract is ambiguous or a fact is missing, stop and report
BLOCKED; do not change frozen interfaces or add parser logic.
```
