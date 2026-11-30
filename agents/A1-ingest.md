# A1 — Ingest Layer: Seven Source Parsers

**Wave:** W1 (after G0)
**Gate:** G1 (with A2/A4; supervisor-run)
**Owns:** concrete parsers, registry registrations, orchestrator, parser tests.
**Must not:** implement analyzers, report writers, CLI commands, or collector.

---

## 1. Read first

1. `AGENTS.md`
2. `docs/03-architecture.md` §6.1–6.6 (frozen interfaces)
3. `docs/04-bundle-format.md` (all source schemas)
4. `docs/02-domain.md` §4 (facts)
5. `docs/07-testing.md` §3, §6, §14
6. `docs/08-security.md` §4.2–4.5
7. `agents/A0-bootstrap.md` (what exists)
8. `STATE.md` (G0 must be `PASS`)

If G0 is not `PASS`, stop. Do not implement around missing interfaces.

---

## 2. Objective

Parse every supported source into the frozen model, with deterministic IDs,
bounded resources, and safe failure:

- `evtx_xml`
- `auditpol_csv`
- `channels_json`
- `host_json`
- `file_listing_json`
- `reg_text`
- `jsonl_events`

A malformed source must produce warnings plus enough information for
`LAC-EV-013`; it must never abort analysis of other sources.

---

## 3. Ownership

You may add/edit:

```text
src/lacuna/ingest/_decode.py
src/lacuna/ingest/evtx_xml.py
src/lacuna/ingest/auditpol_csv.py
src/lacuna/ingest/channels_json.py
src/lacuna/ingest/host_json.py
src/lacuna/ingest/file_listing_json.py
src/lacuna/ingest/reg_text.py
src/lacuna/ingest/jsonl_events.py
src/lacuna/ingest/orchestrator.py
src/lacuna/ingest/__init__.py
src/lacuna/ingest/registry.py        # only to register parsers
tests/unit/ingest/**
tests/fixtures/ingest/**
reports/A1.md
```

Do not edit `ingest/base.py`, `model/**`, `security/**`, `tests/fixtures/builders.py`,
`docs/**`, or any analyze/report/CLI file. If the builder lacks a method, add a
local helper in `tests/fixtures/ingest/` and report it; do not fork the builder.

---

## 4. Deliverables

### 4.1 Decoding helper

`ingest/_decode.py`:

- `read_source_bytes(path, limits)` with size check.
- `decode_text(data, *, kind)`:
  - BOM detection (UTF-8, UTF-16LE/BE),
  - UTF-8 default, UTF-16LE with BOM; `.reg` accepts UTF-16LE/UTF-8,
  - reject invalid bytes with a `ParseError` carrying an offset/message,
  - never use `errors="replace"` silently.
- `read_json(path, limits, *, reject_duplicate_keys=True)`:
  - size cap, `parse_constant` rejects NaN/Infinity,
  - duplicate key rejection where the schema needs it,
  - catch `RecursionError`, `UnicodeDecodeError`, `json.JSONDecodeError`.
- `read_jsonl(path, limits)` yielding parsed objects or line warnings; enforce
  line cap and total line count.

Use only stdlib + `defusedxml`; do not add dependencies.

### 4.2 Parsers

For each parser, set `kind` and `priority` exactly:

| Parser | kind | priority |
|---|---|---|
| `EvtxXmlParser` | `evtx_xml` | 10 |
| `AuditpolCsvParser` | `auditpol_csv` | 20 |
| `ChannelsJsonParser` | `channels_json` | 20 |
| `HostJsonParser` | `host_json` | 30 |
| `FileListingJsonParser` | `file_listing_json` | 10 |
| `RegTextParser` | `reg_text` | 20 |
| `JsonlEventsParser` | `jsonl_events` | 10 |

Each `parse(source, path, ctx) -> ParseResult` must:

- validate the source schema (`lacuna.channels/1`, `lacuna.host/1`, etc.) and
  produce a `ParseWarning(code="schema_mismatch", severity="error")` if wrong;
- enforce file size, event count, field count/length, and line limits;
- return events sorted by `(timestamp_utc, source_id, record_uid)`; artifacts
  sorted by `(timestamp_utc or datetime.min, source_id, artifact_id)`;
- use `event_uid(source_id, record_uid)` and deterministic artifact IDs;
- never store full event messages, script blocks, or unbounded command lines;
- add facts exactly as in `docs/02-domain.md` §4 and `docs/04-bundle-format.md`;
- not import `analyze`, `report`, or `cli`.

Specific requirements:

**`evtx_xml`**

- `defusedxml.ElementTree.iterparse`; clear elements.
- Accept `<Events>` root or a sequence of `<Event>` roots.
- Strip namespaces to local names.
- `timestamp_utc` from `System/TimeCreated@SystemTime`; skip missing/invalid
  with a warning.
- `event_code` from `System/EventID`; missing → `None`, keep event.
- `record_uid`: `event_record_id:<id>` or `ordinal:<n>`.
- `fields`: EventData Data[@Name] + flattened UserData descendants.
- `user_sid`/`user_name` best-effort.
- `channel` from `System/Channel`, fallback to `source.channel`.
- Limit field count/length; ignore extras with one warning per source, not per
  field.

**`auditpol_csv`**

- Header optional; six columns by position.
- Parse quoted fields; handle BOM/UTF-16.
- Normalize GUID uppercase with braces.
- Facts per row (`audit.setting.<GUID>`, `audit.name.<GUID>`,
  `audit.target.<GUID>`), plus derived `config.audit.process_creation`,
  `.process_creation_detail`, `.logon`.
- A row with `No Auditing`/empty inclusion → disabled; `Success`/`Failure` →
  enabled. Unknown GUIDs are retained but do not drive findings.
- Zero usable rows → warning + no derived audit facts (analysis will treat as
  unknown).

**`channels_json`**

- Validate `schema: lacuna.channels/1`.
- Facts with slugs: `config.channel.<slug>.enabled`,
  `.max_size_bytes`, `.record_count`, `.last_write_utc`, `.log_mode`.
- Duplicate channel names: keep first, warn.
- Null fields → null facts, not false.

**`host_json`**

- Validate `schema: lacuna.host/1`.
- Facts: host fields, `config.host.elevated`, Sysmon service state (any
  `Sysmon*`; running wins), Defender realtime, PowerShell winps/core logging,
  transcription/module flags, artifact presence/counts.
- Missing sections → null/unknown, never `false`.
- `services` absent → `config.sysmon.service_state = "unknown"`.

**`file_listing_json`**

- Validate `schema: lacuna.file_listing/1`; `artifact: prefetch` is the v0.1
  case.
- Each file → `ArtifactRecord(kind="prefetch_file", name, path, timestamp_utc=
  modified_utc, attributes=...)`.
- Empty list is valid and distinct from absent.
- Facts `artifact.prefetch.count`, `.earliest_utc`, `.latest_utc`; activity
  counts are derived by A2.
- Do not parse `.pf` content.

**`reg_text`**

- Decode UTF-16LE/UTF-8; parse header, keys, values; handle continuation.
- Whitelist only the prefixes in `docs/04-bundle-format.md` §8.2.
- DWORD/QWORD/string/hex for known values; unknown types → info warning.
- Facts: PowerShell logging flags, channel `Enabled`/`MaxSize`.
- Ignore keys outside the whitelist without warning.
- No registry API, no hive parsing, no `reg import`.

**`jsonl_events`**

- One object per line; required `timestamp_utc` and `fields`.
- Optional channel/provider/event_code/record_id/computer/user/record_uid.
- Skip blank lines; malformed line → warning + continue.
- `raw_ref = jsonl:<line>`.
- Coerce field values to strings, cap count/length.

### 4.3 Orchestrator

`ingest_bundle(bundle, *, limits) -> IngestedBundle`:

- Iterate `bundle.manifest.sources` sorted by `id`.
- Skip a source whose ID appears in `bundle.integrity_errors` (do not read
  tampered bytes); A2 emits `LAC-EV-014`. Record a warning.
- Resolve the safe path; call `get_parser(kind)`.
- Compute `SourceStats` (events, artifacts, first/last, parse_errors, warnings).
- Catch every parser exception: create an empty `IngestedSource`, add a
  `ParseWarning(code="parser_exception", severity="error")`, continue.
- Add base facts for every source: `source.<id>.present=true`, `.events`,
  `.artifacts`, `.first_utc`, `.last_utc`, `.parse_errors`, `.channel`,
  `.kind`. `present` is true even with zero events if the file parsed.
- Merge parser facts with `merge_facts` and the parser priorities.
- Sort events/artifacts; build warnings; return `IngestedBundle`.
- Enforce total event limit; when exceeded, keep the earliest events, add a
  warning, and mark the source degraded via stats/warnings.

`ingest/__init__.py` exports `ingest_bundle`, `Parser`, `ParseResult`,
`ParseContext`.

### 4.4 Registry

Register all seven parsers at import time. `get_parser(kind)` raises
`BundleError` for unknown kinds. Do not use entry points or dynamic imports.

---

## 5. Tests

Write tests under `tests/unit/ingest/` and helpers under
`tests/fixtures/ingest/`. Required per kind:

- happy path with expected events/artifacts/facts,
- empty file/zero rows/empty array,
- malformed record skipped with warning, other records retained,
- encoding/BOM/invalid bytes,
- event/field/line caps,
- timestamp variants (7 fractional digits, offset, naive rejection),
- deterministic UIDs across shuffled input.

Cross-cutting:

- One malformed source does not prevent parsing another.
- `bundle.integrity_errors` source is skipped and not opened.
- Facts priority/conflict: host JSON beats reg text; channels/audit beat evtx.
- No parser imports `analyze`, `report`, or `cli`.
- XML entity/DTD is rejected; no file read canary.
- CSV with quoted commas/header/no header/localized header.
- JSON duplicate keys/NaN/wrong types.
- REG continuation and non-whitelisted keys.
- JSONL bad line continues.

Use the builders from A0. Do not commit real data.

---

## 6. Acceptance (G1 ingest portion)

```bash
uv run pytest tests/unit/ingest -q
uv run ruff check src/lacuna/ingest tests/unit/ingest
uv run mypy src/lacuna/ingest
```

Then parse the committed `clean_minimal` bundle through a small test/CLI helper
and assert:

- all listed sources are present with the expected kinds,
- no unhandled exception on the malformed corpus,
- zero tracebacks in output.

Paste the command output and parser coverage table in `reports/A1.md`.

---

## 7. Pitfalls

- Seven fractional digits: `datetime.fromisoformat` on older Python may reject
  more than 6; truncate deliberately, keep the raw string.
- `Z` is not accepted by all parsers; normalize before parsing.
- Windows paths in JSON are data, not filesystem paths; never open them.
- Do not use `eval`, `pickle`, or `yaml.load`.
- Do not build a DOM for XML; clear elements.
- Do not treat a missing event code as a parse failure.
- Do not use `errors="replace"` without a warning.
- Do not append facts that are not in `docs/02-domain.md`; A2's expectations
  depend on exact keys.
- Sort deterministically before returning.
- If the same fact key conflicts between two parsers, keep the priority winner
  and let `FactStore` record the conflict; never silently overwrite.

---

## 8. Report and handoff

`reports/A1.md` must include:

- parser table: kind → file → priority → facts produced,
- test command/output,
- malformed-input behavior,
- fact keys implemented (exact list),
- deviations/blockers,
- notes for A2 about any fact nuance.

Commit on `agent/A1-ingest`. Do not edit `STATE.md`, docs, or other slices.

---

## 9. Launch prompt

```text
You are A1, the ingest agent for Lacuna, an offline Windows DFIR evidence-trust
analyzer. Work in this repository.

Read, in order: AGENTS.md, docs/03-architecture.md, docs/04-bundle-format.md,
docs/02-domain.md, docs/07-testing.md, docs/08-security.md, agents/A1-ingest.md,
reports/TEMPLATE.md, STATE.md. Confirm G0 is PASS before starting.

You own only src/lacuna/ingest/** (concrete parsers, _decode.py, orchestrator,
__init__.py, registry registrations), tests/unit/ingest/**,
tests/fixtures/ingest/**, and reports/A1.md. Do not edit model/**, security/**,
analyze/**, report/**, cli.py, tests/fixtures/builders.py, docs/**, or STATE.md.

Implement all seven parsers and the orchestrator exactly to the frozen
interfaces and source schemas. Malformed input becomes warnings plus a parse
failure signal, never a traceback or an aborted run. Add facts only with the
exact keys in docs/02-domain.md. Run the G1 ingest acceptance commands after
your last edit. Write reports/A1.md using reports/TEMPLATE.md with verbatim
commands and real output. Commit on branch agent/A1-ingest. Do not mark the gate
PASS.

If a builder method or contract is missing, stop and report BLOCKED with the
exact gap; do not fork the builder or change a frozen interface.
```
