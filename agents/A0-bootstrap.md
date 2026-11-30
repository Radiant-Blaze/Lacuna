# A0 — Bootstrap, Model, Bundle Verify, Fixtures

**Wave:** W0 (must finish before any other agent)
**Gate:** G0 (supervisor-run)
**Owns:** repository/build skeleton, model, bundle loader/verifier, security/util
skeletons, fixture builders, CLI `version`/`verify`, foundation tests.
**Must not implement:** concrete source parsers, analyzers, report writers, the
PowerShell collector, or features outside v0.1.

---

## 1. Read first

1. `AGENTS.md`
2. `docs/01-product.md`
3. `docs/03-architecture.md` (all frozen interfaces)
4. `docs/04-bundle-format.md` (manifest and path rules)
5. `docs/07-testing.md` §3 (builder API)
6. `docs/08-security.md` §4.1–4.2
7. `reports/TEMPLATE.md`
8. `STATE.md` (confirm you are allowed to start)

If a contract is ambiguous or contradictory, report `BLOCKED` with the exact
conflict. Do not invent a new interface.

---

## 2. Objective

Create a repository that:

- installs with `uv sync --dev`,
- imports `lacuna`,
- implements the frozen data model and bundle verification,
- has the parser/analyzer/report protocols and an empty registry,
- has a synthetic bundle builder and a committed minimal valid bundle,
- exposes `lacuna version` and `lacuna verify`,
- passes the foundation tests, ruff, and mypy.

This is the foundation for three parallel slices. Correctness of the interfaces
matters more than feature breadth.

---

## 3. Deliverables

### 3.1 Repository and build

- If the directory is not a git repository, `git init` and commit the existing
  docs as the baseline before your changes.
- `pyproject.toml`:
  - hatchling build backend,
  - project name `lacuna-dfir`, version `0.1.0`, `requires-python = ">=3.11"`,
  - runtime deps: `defusedxml>=0.7,<1`, `PyYAML>=6,<7`, `Jinja2>=3.1,<4`,
  - dev dependency group: `pytest`, `pytest-cov`, `hypothesis`, `jsonschema`,
    `ruff`, `mypy`, `types-PyYAML`,
  - entry point `lacuna = "lacuna.cli:main"`,
  - package data for `catalog/*.yaml` and `report/templates/*.j2`.
  - Do **not** add a collector force-include yet; A6 adds it after A4.
- `uv.lock` generated and committed.
- `.gitignore`: `.venv/`, `dist/`, `build/`, `*.egg-info/`, `__pycache__/`,
  `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/`, `.coverage`, `htmlcov/`,
  `lacuna-out/`, `*.tmp`, `tests/fixtures/generated/`.
- `.github/workflows/ci.yml`: Ubuntu + Windows, Python 3.11 and 3.13;
  `uv sync --dev`, `ruff check .`, `mypy src`, `pytest -q`.
- `src/lacuna/__init__.py` with `__version__ = "0.1.0"`.
- `src/lacuna/__main__.py`.

### 3.2 Errors, util, security

- `errors.py` exactly as `docs/03-architecture.md` §6.13.
- `util/hashing.py`: `sha256_bytes`, `sha256_file`, lowercase hex.
- `util/time.py`: `parse_utc(text)`, `format_utc(dt)`, `ensure_utc(dt)`;
  timezone-aware only; accept `Z`/offsets; up to 7 fractional digits; reject
  naive; normalize to UTC.
- `util/ids.py`: `stable_id(*parts) -> 16 hex`, `event_uid(source_id,
  record_uid)`, `artifact_id(...)`.
- `security/limits.py`: defaults from `docs/03-architecture.md` §9.
- `security/paths.py`: `validate_source_path`, `safe_join`,
  `check_casefold_collisions`. Follow `docs/04-bundle-format.md` §1.5.
- `security/safe_xml.py`: a small wrapper around `defusedxml` iterparse used by
  A1; no `xml.etree` fallback.
- `security/text.py`: `strip_control`, `strip_ansi`, `truncate`, `excerpt`.
  A0 provides tested primitives; A5 hardens.

### 3.3 Model (exact interfaces)

Implement every dataclass/protocol in `docs/03-architecture.md` §6:

- `model/events.py`: `TimeWindow`, `EvidenceEvent`, `ParseWarning`,
  `SourceStats`, `EventIndex`.
- `model/bundle.py`: `SourceRef`, `IntegrityIssue`, `Manifest`,
  `LoadedBundle`, `load_bundle`.
- `model/artifacts.py`: `ArtifactRecord`.
- `model/facts.py`: `FactValue`, `Fact`, `FactConflict`, `FactStore`,
  `merge_facts`.
- `model/ingest.py`: `IngestedSource`, `IngestedBundle`.
- `model/findings.py`: enums, `EvidenceRef`, `FindingDraft`, `Finding`.
- `model/report.py`: `ExpectationResult`, `SourceAssessment`, `CoverageItem`,
  `ReportSummary`, `AnalysisReport`.

Implement `EventIndex` with the queries in §6.1. Build once; queries must not
scan all events for every call. Use dictionaries by source, normalized channel,
and event code, plus sorted tuples.

Implement `FactStore` and `merge_facts` with priority/conflict rules. Facts are
immutable after construction. `FactValue` is limited to the union in the doc;
reject unsupported types with `TypeError`.

### 3.4 Bundle loader/verifier

- `load_bundle(path, *, verify_hashes=True, allow_unverified=False, limits=None)`.
- Read `manifest.json` with a hard size cap.
- Parse JSON with duplicate-key rejection and NaN/Infinity rejection.
- Validate schema `lacuna.bundle/1`, required fields, types, source ID pattern,
  unique IDs, supported kinds (`SUPPORTED_SOURCE_KINDS` constant with all seven),
  path syntax/containment/casefold collisions, symlink rejection, size limits.
- Verify existence, size, SHA-256.
- Invalid schema/path/duplicate/unknown kind → `BundleError` (exit 3), even with
  `allow_unverified`.
- Hash/size/missing file → collect `IntegrityIssue`; raise `IntegrityError`
  unless `allow_unverified`; otherwise return `verified=False` with issues.
- `manifest_sha256` is SHA-256 of raw `manifest.json` bytes.
- Do not read source content during verify beyond hashing.

### 3.5 Protocols and registry stubs

- `ingest/base.py`: `ParseContext`, `ParseResult`, `Parser` exactly.
- `ingest/registry.py`: `PARSERS = {}`, `register`, `get_parser` raising
  `BundleError` for unknown kind. A1 fills it.
- `analyze/base.py`: `AnalysisOptions`, `AnalysisContext`, `Analyzer` exactly.
- `report/base.py`: `ReportWriter`, `write_reports` signature. The A0
  implementation may raise `NotImplementedError`; A3 replaces it. Do not let
  `lacuna analyze` exist yet.
- `ingest/orchestrator.py` may exist as a stub; A1 implements.

### 3.6 CLI skeleton

`cli.py` must support only:

```text
lacuna [--debug] [--no-color] version
lacuna [--debug] [--no-color] --version
lacuna [--debug] [--no-color] verify BUNDLE [--json]
```

- `version` prints `lacuna 0.1.0`.
- `verify` uses `load_bundle(allow_unverified=True)` to collect all issues; prints
  the text format in `docs/06-cli-ux.md` §2 or JSON schema
  `lacuna.verify/1`; exits 0 if no issues, 3 otherwise.
- `--debug` adds a traceback for unexpected errors; expected bundle errors print
  a concise message.
- `--no-color` is parsed but no color is required yet.
- Do not add `analyze`, `sources`, `explain`, `catalog`, or `collect` commands;
  A3 adds them. `build_parser()` must be easy to extend.
- `main(argv=None) -> int`; `__main__` raises `SystemExit(main())`.

### 3.7 Fixtures and builders

Implement `tests/fixtures/builders.py` with the exact API in
`docs/07-testing.md` §3. It must:

- write valid manifests with hashes, sizes, source IDs, kinds, paths;
- write valid XML/JSON/CSV/REG/JSONL for all seven kinds;
- support `tamper` modes `byte`, `hash`, `size`, `path`, `missing`;
- support `add_missing`;
- be deterministic; no wall-clock values;
- not depend on `lacuna.ingest` parsers (fixtures are source text, not parsed).

Implement `make_clean_bundle(root)` to build the full 24-hour baseline scenario
in `docs/07-testing.md` §4 (10+ events per source, consistent audit config,
channels, host, Prefetch). It is used by analysis/golden tests and is not
required to be committed.

Create a committed `tests/fixtures/bundles/clean_minimal/` using the builder or
by hand. It must verify cleanly and contain at least one file for each source
kind (minimal valid content is fine; it is the verify/CLI smoke fixture, not the
golden baseline). Include `manifest.json`, sources, and no real data.

Also create a committed `tests/fixtures/bundles/clear_security/`: a valid bundle
with a Security `1102` event (plus minimal valid System/audit/channels/host/
Prefetch sources) so A3's CLI/golden tests can exercise the critical clear
finding without building a bundle in the test. It must verify hash-clean; it does
not need to be a rich scenario.

Provide pytest fixtures in `tests/conftest.py`:

- `fixed_now` = `2026-11-30T12:00:00Z`.
- `clean_bundle` = path to the committed bundle.
- `tmp_bundle(tmp_path)` = a `BundleBuilder` rooted in `tmp_path`.

### 3.8 Tests

Required:

- Manifest: valid, missing fields, wrong types, unknown schema, duplicate keys,
  NaN, oversized, duplicate source IDs, unknown kind.
- Paths: `..`, absolute, backslash, drive letter, ADS, reserved name, trailing
  dot/space, casefold collision, symlink (skip if the OS refuses to create one).
- Verify: clean, byte tamper, size tamper, missing file, `allow_unverified`,
  manifest hash stability.
- FactStore: priority, conflict recording, missing key, `require`.
- EventIndex: by source/channel/code, count, first/last, between, sorting.
- Builders: round-trip for all seven kinds, tamper modes, deterministic hashes.
- CLI: version, verify clean exit 0, verify tampered exit 3, `--json` shape,
  unknown command exit 2.
- Time: `Z`, offsets, 7 fractional digits, naive rejection, formatting.
- Security: path traversal cannot read outside a `tmp_path` root (use a canary
  file); no source file is opened for a path that fails validation.

### 3.9 Report

Write `reports/A0.md` from `reports/TEMPLATE.md`, including:

- the exact interfaces implemented (list of files/symbols),
- test commands + output,
- the manifest hash of `clean_minimal`,
- any contract ambiguities and how you resolved them (should be none),
- known stubs and who owns them.

Commit on branch `agent/A0-bootstrap`. Do not edit `STATE.md`, `docs/`, or
`AGENTS.md`.

---

## 4. Acceptance (G0)

Run after the last edit and paste output in the report:

```bash
uv sync --dev
uv run pytest -q
uv run ruff check .
uv run mypy src
uv run lacuna version
uv run lacuna verify tests/fixtures/bundles/clean_minimal
# Cross-platform tamper: copy the bundle, flip one byte in the first source.
uv run python -c "import shutil,pathlib; s=pathlib.Path('tests/fixtures/bundles/clean_minimal'); d=pathlib.Path('lacuna-bad'); shutil.rmtree(d, ignore_errors=True); shutil.copytree(s,d); p=next((d/'sources').iterdir()); b=bytearray(p.read_bytes()); b[0]^=1; p.write_bytes(b); print(p)"
uv run lacuna verify lacuna-bad; echo "exit=$?"   # expect 3
```

Also verify JSON output:

```bash
uv run lacuna verify tests/fixtures/bundles/clean_minimal --json
```

Pass criteria:

- All commands exit as expected.
- The tampered bundle exits 3 with `hash_mismatch`.
- No concrete parser/analyzer logic is present.
- The frozen interfaces exist exactly; A1/A2/A3 can import them.
- No real data, secrets, absolute paths in committed fixtures, or network calls.

---

## 5. Pitfalls

- Do **not** use `datetime.utcnow()` or naive datetimes.
- Do **not** use `Path.resolve()` without checking containment; symlinks and
  Windows junctions are hostile input.
- Do **not** accept duplicate JSON keys silently.
- Do **not** use `yaml.load`; only `safe_load` when A2 adds the catalog.
- Do **not** build a DOM for the manifest or sources.
- Do **not** implement parsers "just to make the fixture work"; A1 owns them.
- Do **not** add a runtime dependency.
- CI must pass on Windows; path comparisons are case-insensitive there. Test the
  casefold collision logic explicitly.
- If symlink tests need privileges, skip with a clear reason; do not remove the
  path check.

---

## 6. Handoff

When done, the next agents need:

- importable model/protocols,
- a working `BundleBuilder`,
- committed `clean_minimal` and `clear_security` bundles,
- `lacuna verify` behavior and exit codes,
- a green G0.

Do not start A1/A2/A4 work. Stop after the report.

---

## 7. Launch prompt

```text
You are A0, the bootstrap agent for Lacuna, an offline Windows DFIR evidence-trust
analyzer. Work in this repository.

Read, in order: AGENTS.md, docs/01-product.md, docs/03-architecture.md,
docs/04-bundle-format.md, docs/07-testing.md, docs/08-security.md,
agents/A0-bootstrap.md, reports/TEMPLATE.md, STATE.md.

You own only:
- pyproject.toml, uv.lock, .gitignore, .github/workflows/ci.yml
- src/lacuna/__init__.py, __main__.py, errors.py, cli.py
- src/lacuna/model/**, src/lacuna/util/**, src/lacuna/security/**
- src/lacuna/ingest/base.py, ingest/registry.py, analyze/base.py, report/base.py
- tests/conftest.py, tests/fixtures/builders.py,
  tests/fixtures/bundles/clean_minimal/**, tests/fixtures/bundles/clear_security/**
- tests/unit/model/**, tests/unit/test_verify.py, tests/integration/cli/test_version.py,
  tests/integration/cli/test_verify.py, tests/fixtures/test_builders.py
- reports/A0.md

Do not implement concrete parsers, analyzers, report writers, or the PowerShell
collector. Do not edit docs/, AGENTS.md, SUPERVISOR.md, or STATE.md. Do not
change frozen interfaces in docs/03-architecture.md or docs/04-bundle-format.md.
If a contract is ambiguous, stop and report BLOCKED with the exact conflict.

Implement the deliverables in agents/A0-bootstrap.md. Run the G0 acceptance
commands after your last edit. Write reports/A0.md using reports/TEMPLATE.md,
with verbatim commands and real output. Commit your work on branch
agent/A0-bootstrap. Do not mark the gate PASS; the supervisor does that.

If you are blocked, stop and report exactly what is missing. Do not invent
features or work around a frozen contract.
```
