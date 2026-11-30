# A3 — Surface: CLI, JSON/Markdown/HTML Reports

**Wave:** W2 (after A1, A2, A4)
**Gate:** G2 (supervisor-run)
**Owns:** report writers, CLI commands, console UX, golden tests.
**Must not:** change the analysis model, parse sources, or implement collector
logic.

---

## 1. Read first

1. `AGENTS.md`
2. `docs/06-cli-ux.md` (all commands/exits)
3. `docs/05-findings.md` (finding object, report schema, rendering)
4. `docs/03-architecture.md` §6.9–6.12
5. `docs/07-testing.md` §7, §11
6. `docs/08-security.md` §4.7–4.8
7. `agents/A2-analysis.md`, `agents/A4-collector.md`
8. `STATE.md` (G1 must be `PASS`)

G1 must be `PASS`. A3 depends on the real `analyze_bundle` and the collector
wrapper.

---

## 2. Objective

Deliver the analyst surface:

- deterministic `report.json`, `report.md`, and self-contained `report.html`,
- `analyze`, `sources`, `explain`, `catalog`, `collect` commands,
- correct exit codes, atomic writes, and safe console output,
- golden tests proving the surface is stable.

---

## 3. Ownership

```text
src/lacuna/report/**
src/lacuna/cli.py
tests/unit/report/**
tests/integration/cli/**
tests/integration/golden/**
reports/A3.md
```

Do not edit `model/**`, `ingest/**`, `analyze/**`, `collect.py`, `collector/**`,
`tests/fixtures/builders.py`, docs, or `STATE.md`.

If a report field is missing from the model, report it; do not mutate the model
or recompute analysis in a renderer.

---

## 4. External interfaces

From A2:

- `analyze_bundle(bundle, ingested, *, options) -> AnalysisReport`.
- `FINDING_DEFS` (ordered metadata for the 14 finding types).
- `load_catalog(path=None)` returning an object with:
  - `.version: str`
  - `.sha256: str`
  - `.expectations`: iterable of items with `.id`, `.kind`, `.title`,
    `.finding` (or the equivalent fields A2 documents).
  If A2's names differ, adapt at the call site; do not edit A2.
- `AnalysisReport` and nested dataclasses exactly as in
  `docs/03-architecture.md` §6.9.

From A4:

```python
def run_collect(
    *,
    out_dir: Path,
    start: datetime,
    end: datetime,
    channels: tuple[str, ...],
    max_events_per_channel: int,
    dry_run: bool,
) -> int: ...
```

Wire this into `lacuna collect`; do not reimplement it.

From A0:

- `load_bundle`, `ingest_bundle`, `Limits`, `parse_utc`, `format_utc`, exit
  constants, `LacunaError` hierarchy.

---

## 5. Deliverables

### 5.1 JSON writer

`report/json_report.py`:

- Schema `lacuna.report/1`, exact shape in `docs/05-findings.md` §6.
- `ensure_ascii=False`, `sort_keys=True`, indent 2, trailing newline, UTF-8.
- No analyst/bundle absolute paths, environment variables, or wall-clock values
  other than `generated_utc` (from `report.generated_utc`). Host-internal
  evidence paths may appear and are escaped/capped.
- Every finding includes required fields; every finding has ≥1 evidence ref
  (assert and raise `AnalysisError` if not).
- Timestamps use `format_utc` (`...Z`, seconds).
- Validate your own output in tests with `jsonschema` against a schema you
  commit under `tests/integration/cli/report.schema.json` (test-only file).

### 5.2 Markdown writer

`report/markdown.py`:

- Section order and content from `docs/05-findings.md` §7.1.
- Deterministic; no locale formatting.
- Escape table cells (`|`, backticks, control chars), do not render raw HTML.
- Evidence excerpts capped/ sanitized.
- Include method/limits/reproduction.
- No analyst/bundle absolute paths; host-internal evidence paths are allowed.

### 5.3 HTML writer

`report/html.py` + `report/templates/report.html.j2`:

- Jinja2 `Environment(autoescape=True)`; every dynamic value autoescaped.
- No `|safe` on bundle-derived data.
- CSP meta exactly as `docs/05-findings.md` §7.2.
- No `<script>`, `<iframe>`, `<object>`, `<embed>`, external fonts/images/CSS.
- Documentation links allowed (`<a href="https://...">`, `rel="noopener
  noreferrer"`).
- Accessible: `lang="en"`, table captions/`scope`, heading order, labels with
  colors, print CSS.
- Sanitize control/ANSI characters; cap excerpts.
- Self-contained; include the CSS inline.

### 5.4 `write_reports`

`report/base.py` is owned by A0; A3 implements the function there (it is the
only cross-owned file A3 may edit, and only `write_reports`). Requirements:

- `formats` validated by the CLI; writer assumes valid.
- Atomic writes: `.tmp.<pid>` then `os.replace`.
- Refuse `out_dir` inside `bundle_root` (defense in depth).
- Create the output directory; do not delete unrelated files.
- Return `{format: path}` in requested order.
- JSON/MD/HTML filenames fixed.

If A0's stub signature differs, report it; do not change the public signature.

### 5.5 CLI

`cli.py` implements:

```text
lacuna [--debug] [--no-color] version
lacuna [--debug] [--no-color] --version
lacuna [--debug] [--no-color] verify BUNDLE [--json]
lacuna [--debug] [--no-color] sources BUNDLE [--json] [--allow-unverified]
       [--now ISO] [--catalog PATH] [--max-events N] [--max-source-mb N]
lacuna [--debug] [--no-color] analyze BUNDLE -o DIR [--format LIST] [--now ISO]
       [--fail-on LEVEL] [--allow-unverified] [--catalog PATH]
       [--max-events N] [--max-source-mb N]
lacuna [--debug] [--no-color] explain REPORT.json INSTANCE_ID [--json]
lacuna [--debug] [--no-color] catalog [--json] [--catalog PATH]
lacuna [--debug] [--no-color] collect --out DIR --start ISO --end ISO
       [--channels LIST] [--max-events-per-channel N] [--dry-run]
```

Behavior details are in `docs/06-cli-ux.md`. Critical:

- `analyze` requires `-o`; refuses an output directory inside the bundle.
- `--format` comma-separated, default `json,md,html`; duplicates ignored;
  invalid/empty → exit 2.
- `--now` timezone-aware; default current UTC; passed to `AnalysisOptions`.
- `--fail-on` default `none`; exit 10 if any finding ≥ threshold.
- `--allow-unverified`: load with `allow_unverified=True`; run analysis; A2
  emits 014. Without it, catch `IntegrityError`, print issues, exit 3.
- `--max-events`/`--max-source-mb` override `Limits` via
  `dataclasses.replace`; positive integers only.
- `sources` runs the full pipeline and prints the source table/JSON.
- `explain` reads an existing report; unknown ID/invalid report → exit 2.
- `catalog` uses A2's metadata/loader; invalid custom catalog → exit 4.
- `collect` calls `run_collect` exactly; non-Windows message comes from A4.
- `version`/`--version` print `lacuna 0.1.0`.
- `--debug` prints a traceback only for unexpected/internal errors (exit 4).
- `--no-color`/`NO_COLOR`; no color-only meaning.
- Errors to stderr, data to stdout.
- Catch `LacunaError` and map `exit_code`; do not catch `KeyboardInterrupt`.
- `main(argv=None) -> int`; no `sys.exit` inside.

### 5.6 Console

- Summary format from `docs/06-cli-ux.md` §4.
- Sanitize all bundle-derived strings; truncate to 200 chars.
- If no findings: "No trust findings were produced." plus "This does not
  establish that the host is clean."
- `--fail-on` line and exit 10.
- Wrote line uses the paths the user requested, not absolute paths beyond what
  the user passed.

---

## 6. Tests

### 6.1 Unit report

- JSON schema validation; sorted keys; required fields; no analyst/bundle
  absolute paths (host evidence paths allowed); timestamps; empty findings; caps.
- Markdown section order; escaping of `|`, backticks, `<script>`; no raw HTML.
- HTML: CSP present; no `<script>`/`<iframe>`/external assets; `<script>` in
  host/user/fields appears escaped; `lang`; table captions; print CSS; no
  `|safe`.
- Every finding has evidence; renderer raises on a malformed finding.
- Atomic write (no partial file) and refusal of output inside bundle.

### 6.2 CLI integration

- `version`, `--version`.
- `verify` clean/fail/JSON.
- `analyze`: default and explicit formats; output paths; JSON validates;
  HTML/text; `--now` determinism (two runs byte-identical); output inside bundle
  refused; existing files overwritten atomically.
- `--format` invalid/duplicate/empty.
- `--fail-on` boundaries (`none`, `high`, `critical`).
- `--allow-unverified` without/with flag.
- `sources` text/JSON/reasons.
- `explain` known/unknown ID/invalid report.
- `catalog` text/JSON/custom invalid.
- `collect` dispatch: monkeypatch `run_collect` to assert args; non-Windows path
  from A4.
- Exit codes `0,2,3,4,10` for representative paths.
- `NO_COLOR`/`--no-color`.
- No traceback for expected bundle/parse errors.

### 6.3 Golden

- Build the baseline with `make_clean_bundle(tmp_path)`; use the committed
  `tests/fixtures/bundles/clear_security/` for the clear scenario.
- `--now 2026-11-30T12:00:00Z`.
- Compare JSON/MD/HTML byte-for-byte to `tests/integration/golden/...`.
- Run twice; compare run1 vs run2.
- Golden files must not contain the analyst's absolute paths/usernames;
  host-internal evidence paths are allowed.

---

## 7. Acceptance (G2)

Use `$env:TEMP` and the venv `Scripts/` path on Windows; the `/tmp` paths below
are illustrative.

```bash
uv run pytest tests/unit/report tests/integration/cli tests/integration/golden -q
uv run ruff check src/lacuna/report src/lacuna/cli.py tests/unit/report tests/integration
uv run mypy src/lacuna/report src/lacuna/cli.py
uv run lacuna analyze tests/fixtures/bundles/clear_security -o /tmp/lacuna-g2 \
  --format json,md,html --now 2026-11-30T12:00:00Z
uv run python -m json.tool /tmp/lacuna-g2/report.json > /dev/null
```

Also:

- `lacuna explain /tmp/lacuna-g2/report.json <instance_id>` works.
- `lacuna catalog --json` works.
- HTML grep: no `<script`, no `src="http`, no `href="http` except documentation
  links; CSP present.
- Two runs byte-identical.

Paste the output and golden paths in `reports/A3.md`.

---

## 8. Pitfalls

- Do not use `markupsafe` directly unless Jinja2 brings it; rely on autoescape.
- Do not put raw evidence in HTML attributes without escaping; Jinja handles it.
- Do not render full command lines/messages; use excerpts.
- Do not include the bundle's absolute path in the report; use the directory name
  or user-provided relative path.
- Do not use wall-clock in renderers; use `report.generated_utc`.
- Do not sort findings in the renderer; trust the engine's order.
- Do not let `--fail-on` change the report contents; only the exit code.
- Do not write a partial report if one format fails; write all to temp files
  first, then replace, or fail before writing.
- Do not implement analysis in the CLI; call A2.
- Do not reimplement collector logic; call A4.
- Do not add a GUI or JavaScript.

---

## 9. Report and handoff

`reports/A3.md`:

- command → output table,
- report schema validation output,
- golden file hashes,
- determinism evidence,
- HTML security checks,
- deviations/blockers.

Commit on `agent/A3-surface`.

---

## 10. Launch prompt

```text
You are A3, the surface agent for Lacuna, an offline Windows DFIR evidence-trust
analyzer. Work in this repository.

Read, in order: AGENTS.md, docs/06-cli-ux.md, docs/05-findings.md,
docs/03-architecture.md, docs/07-testing.md, docs/08-security.md,
agents/A3-surface.md, reports/TEMPLATE.md, STATE.md. Confirm G1 is PASS.

You own only src/lacuna/report/**, src/lacuna/cli.py, tests/unit/report/**,
tests/integration/cli/**, tests/integration/golden/**, and reports/A3.md. You may
implement `write_reports` in src/lacuna/report/base.py (A0 stub) but must not
change its public signature. Do not edit model/**, ingest/**, analyze/**,
collect.py, collector/**, tests/fixtures/builders.py, docs/**, or STATE.md.

Implement the JSON/Markdown/HTML writers and all CLI commands exactly to
docs/06-cli-ux.md and docs/05-findings.md. The HTML must be self-contained, with
no JavaScript/external assets, autoescaped, CSP, and accessible. The JSON must
match the report schema and never include analyst/bundle absolute paths
(host-internal evidence paths are allowed). Run the G2 acceptance
commands after your last edit. Write reports/A3.md using reports/TEMPLATE.md with
verbatim commands and real output. Commit on branch agent/A3-surface. Do not mark
the gate PASS.

If a model field, catalog accessor, or collector interface is missing, stop and
report BLOCKED with the exact gap; do not change another agent's contract.
```
