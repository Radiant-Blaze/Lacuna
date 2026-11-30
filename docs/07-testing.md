# 07 — Test Strategy and Fixture Contract

**Status:** frozen for v0.1. Tests prove behavior; the report proves the tests
ran.

---

## 1. Philosophy

1. **Behavior, not implementation.** Test the observable contract: parsed events,
   facts, findings, report bytes, exit codes.
2. **Every finding has a positive and a negative test.** The negative test is as
   important as the positive one: a clean or indeterminate fixture must not
   produce the finding.
3. **Synthetic only.** No real hostname, username, SID, path, hash of private
   data, or log excerpt is committed. Use `WS-01`, `analyst`, `S-1-5-21-...-1001`,
   and `C:\Users\analyst`.
4. **Deterministic.** Fixed timestamps, fixed `--now`, sorted output. No sleeps,
   no network, no wall-clock assertions.
5. **Fast by default.** Unit and integration tests run in seconds. Performance
   and Windows collector tests are marked and run in the gate.
6. **Failure is a feature.** Malformed inputs must produce warnings/findings, not
   tracebacks. Test them.
7. **No tautologies.** Do not test that a constant equals itself, that a mock was
   called, or that a function returns a value it was given. Test a consumer-
   visible consequence.

---

## 2. Layers

| Layer | Location | Scope | Speed |
|---|---|---|---|
| Unit | `tests/unit/**` | Parsers, facts, analyzers, report renderers, model, security helpers | ms |
| Integration | `tests/integration/cli/**` | CLI commands, exit codes, files, JSON/HTML output | seconds |
| Golden | `tests/integration/golden/**` | Byte-identical reports for fixed bundles + `--now` | seconds |
| Security | `tests/security/**` | Hostile inputs, injection, resource limits | seconds |
| Performance | `tests/perf/**` | 100k-event bundle, time and memory | tens of seconds, marked `slow` |
| Collector | `tests/collector/**` | PowerShell dry-run/smoke, manifest validation | seconds, Windows only |

Test markers: `windows`, `slow`, `security`, `perf`. `pytest -q` runs
everything; use `-m 'not slow'` for a fast iteration loop. The gate runs
`slow`/`perf` explicitly as well. `windows` tests skip on non-Windows.

---

## 3. Fixture builders (frozen API)

A0 implements `tests/fixtures/builders.py`. A1/A2/A3 use it; they do not edit it.
If a method is missing, add a local helper in your own test module or report a
blocker. Do not fork the builder.

### 3.1 Types

```python
@dataclass(frozen=True)
class EventSpec:
    timestamp: datetime              # timezone-aware UTC
    event_code: int | None
    channel: str
    provider: str = "Microsoft-Windows-Test"
    record_id: int | None = None
    user: str | None = None
    fields: Mapping[str, str] = field(default_factory=dict)
    computer: str = "WS-01"

@dataclass(frozen=True)
class AuditRow:
    subcategory: str
    guid: str
    inclusion: str
    exclusion: str = ""
    target: str = "SYSTEM"

@dataclass(frozen=True)
class ChannelSpec:
    log_name: str
    is_enabled: bool = True
    max_size_bytes: int = 67_108_864
    record_count: int = 1000
    last_write_utc: datetime | None = None
    log_mode: str = "Circular"

@dataclass(frozen=True)
class FileSpec:
    name: str
    size: int = 1234
    modified_utc: datetime | None = None
    created_utc: datetime | None = None
    accessed_utc: datetime | None = None
```

### 3.2 `BundleBuilder`

```python
class BundleBuilder:
    def __init__(
        self,
        root: Path,
        *,
        bundle_id: str = "test-bundle",
        created_utc: datetime = ...,
        window: tuple[datetime, datetime] | None = (..., ...),
        host: Mapping[str, Any] | None = None,
    ) -> None: ...

    def add_evtx(
        self,
        source_id: str,
        channel: str,
        events: Iterable[EventSpec],
        *,
        collected_utc: datetime | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None: ...

    def add_auditpol(
        self,
        rows: Iterable[AuditRow],
        *,
        source_id: str = "auditpol",
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_channels(
        self,
        channels: Iterable[ChannelSpec],
        *,
        source_id: str = "channels",
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_host(
        self,
        *,
        source_id: str = "host",
        elevated: bool = True,
        host: Mapping[str, Any] | None = None,
        services: Iterable[Mapping[str, str]] = (),
        defender: Mapping[str, Any] | None = None,
        powershell: Mapping[str, Any] | None = None,
        artifacts: Mapping[str, Any] | None = None,
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_file_listing(
        self,
        source_id: str,
        artifact: str,
        files: Iterable[FileSpec],
        *,
        root: str = "C:\\Windows\\Prefetch",
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_reg_text(
        self,
        source_id: str,
        text: str,
        *,
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_jsonl(
        self,
        source_id: str,
        events: Iterable[EventSpec],
        *,
        collected_utc: datetime | None = None,
    ) -> None: ...

    def add_raw_source(
        self,
        source_id: str,
        kind: str,
        relative_path: str,
        content: bytes,
        *,
        channel: str | None = None,
        collected_utc: datetime | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None: ...

    def add_missing(
        self,
        *,
        source_id: str | None = None,
        kind: str | None = None,
        channel: str | None = None,
        reason: str = "collection_error",
        detail: str = "",
    ) -> None: ...

    def tamper(
        self,
        source_id: str,
        *,
        mode: str = "byte",            # byte | hash | size | path | missing
    ) -> None: ...

    def write(self, *, manifest_overrides: Mapping[str, Any] | None = None) -> Path: ...
```

`write()` writes the manifest last and returns the bundle root. It hashes every
source. `tamper()` mutates the source file or manifest after `write()` for
integrity tests (call it after writing).

### 3.3 Convenience

```python
def make_event(
    when: datetime,
    code: int,
    channel: str,
    *,
    record_id: int | None = None,
    user: str = "analyst",
    fields: Mapping[str, str] | None = None,
) -> EventSpec: ...

def make_clean_bundle(root: Path) -> Path: ...
```

`make_clean_bundle` builds the full 24-hour baseline in §4 in a temporary
directory. The committed `tests/fixtures/bundles/clean_minimal/` is a smaller
**valid** bundle used for `verify` and CLI smoke tests; it is not required to
produce zero findings, because A0 does not implement parsers. Golden/analysis
tests use `make_clean_bundle`.

### 3.4 Determinism rules

- Default timestamps: `2026-11-23T00:00:00Z` through `2026-11-30T00:00:00Z`.
- Default `created_utc`: `2026-11-30T12:00:00Z`.
- Default `--now`: `2026-11-30T12:00:00Z`.
- Default host: `WS-01`, Windows 11, build `22631.4460`, timezone `UTC`.
- Sequence numbers/record IDs are assigned deterministically if omitted.
- XML/JSON serialization is stable (sorted fields where order is not semantic).

---

## 4. Baseline fixture: generated by `make_clean_bundle`

Purpose: prove that a well-formed, consistent bundle produces **zero**
`high`/`critical` findings. This is a builder-generated scenario; the committed
`clean_minimal` directory is only the verify/CLI smoke fixture described in
§3.3.

Setup:

- Window: `2026-11-29T00:00:00Z` .. `2026-11-30T00:00:00Z` (24 h).
- Security: 4624, 4634, 4688 (10 events), 4719 that **adds** auditing (not
  weakening), no 1102.
- System: 7036 normal service events, 6005/6006 pair at boot (before window),
  no 104.
- Sysmon: 1 events matching the 4688 events, 11/12/13 events.
- Microsoft-Windows-PowerShell/Operational: 4104 matching powershell.exe runs.
- Auditpol: Process Creation `Success and Failure`, Logon `Success`.
- Channels: Security/System/Sysmon/PowerShell enabled, 64 MiB, last write within
  window.
- Host: elevated, Sysmon running, WinPS script block logging true, Core false.
- Prefetch: 10 files matching executions, modified in window.
- `collection.missing`: none.

Expected:

- `findings` contains no `high`/`critical`.
- `LAC-EV-012` must not fire (channels ≥ 64 MiB).
- `LAC-EV-004` must not fire (continuous events, no 6 h gap).
- `LAC-EV-005` must not fire (full span).
- Coverage: `process_execution`, `powershell_execution`, `logon_activity`,
  `log_integrity` all `observed`.
- Exit 0 with default `--fail-on none`.

Any low/info findings must be intentional and documented in the fixture test.

---

## 5. Scenario matrix

Each scenario is built in `tmp_path`; no committed binary evidence. Expected
findings are exact sets unless marked "optional".

| # | Fixture | Injection | Expected findings | Must not fire |
|---|---|---|---|---|
| 1 | `clean_minimal` | none | none high/critical | 001, 002, 004, 005, 007, 008, 009, 010, 011, 013, 014 |
| 2 | `clear_security` | Security 1102 at 02:11, events before/after | 001 critical; Security suppressed | 005 for Security; 007 |
| 3 | `clear_system` | System 104 naming System | 001 critical; System suppressed | 005 for System |
| 4 | `audit_weakened` | 4719 Process Creation removes Success; Sysmon 1 present; no 4688 after | 002 high; 007 high (optional if zero 4688) | 010 |
| 5 | `audit_readiness` | audit disabled, Sysmon absent, Prefetch executions | 002 high | 007 (audit not enabled) |
| 6 | `service_stop` | 1100 + 6 h gap + witness activity | 003 high; 004 suppressed/explained | 004, 005 for Security |
| 7 | `gap_security` | 6 h hole, witness activity, no suppression | 004 medium | 001, 005 |
| 8 | `retention_start` | Security starts 12 h after System activity | 005 high/medium | 004 (gap before first is not 004) |
| 9 | `end_gap` | Security stops 12 h before System activity | 005 high/medium | 004 (gap after last is not 004) |
| 10 | `future_timestamps` | 5 Security events at collected+2 h | 006 medium | 004 unless gap qualifies |
| 11 | `missing_4688` | audit enabled, Sysmon 1 events, 4688=0 | 007 high | 010 (no 4688 to compare) |
| 12 | `missing_4104` | WinPS logging true, powershell.exe runs, 4104=0 | 008 medium | 007 |
| 13 | `missing_4104_core` | Core logging true, pwsh runs, Core 4104=0 | 008 medium | 008 winps |
| 14 | `sysmon_stopped` | Sysmon 4 stop + service stopped | 009 high; Sysmon suppressed | 007 |
| 15 | `sysmon_filtered` | Sysmon runs, 4688 events, other Sysmon events, no event 1 | 009 medium/low | 007 |
| 16 | `exec_disagreement` | 10 Sysmon 1, 1 matching 4688, audit enabled, 3+ unmatched | 010 medium | 007 |
| 17 | `missing_security` | no evtx-security; `collection.missing` access_denied | 011 high | 007 (source unavailable) |
| 18 | `missing_config` | no host/audit/channels sources | 011 medium; expectations indeterminate | 002 (unknown) |
| 19 | `channel_disabled` | channels Security disabled; Security XML present with events | 012 medium | 001 |
| 20 | `channel_small` | Security max size 10 MiB | 012 low | 001 |
| 21 | `parse_failure` | malformed XML in Security; other sources valid | 013 high; Security unavailable | 007 (source unavailable) |
| 22 | `partial_parse` | 1 bad event timestamp among 100 | 013 medium; source degraded | 001 |
| 23 | `hash_mismatch` | tamper byte; analyze without flag | exit 3, no report | all |
| 24 | `hash_mismatch_allowed` | same + `--allow-unverified` | 014 critical; source unavailable | findings from that source |
| 25 | `path_escape` | manifest path `../outside` | exit 3 | all |
| 26 | `duplicate_ids` | two sources with same id | exit 3 | all |
| 27 | `unknown_kind` | kind `evtx_binary` | exit 3 | all |
| 28 | `inferred_window` | no manifest window | info warning; 005/011 not fired | 005, 011 |
| 29 | `idle_empty` | sources present, zero events, no witness activity | no high findings | 004 |
| 30 | `prefetch_only` | Prefetch files, no 4688/Sysmon, audit disabled | 002 high | 007 |

Notes:

- Scenario 2: 001 suppresses 005 for Security. 007 must be `indeterminate`
  because Security is suppressed.
- Scenario 4: if 4688 existed before the change, 007 may fire with zero 4688
  after; the expectation uses window counts. Document the exact setup in the
  test. Prefer a window where 4688=0 to make 007 deterministic.
- Scenario 6: 003's severity is high when a gap follows; 004 may also fire
  unless the test marks 003 as explaining the gap. Engine rule: 004 is skipped
  when a suppression event is at an edge. Test that.
- Scenario 15: `EXP-SYSMON-1` requires other Sysmon events; ensure 11/12 exist.
- Scenario 17: no Security source and no 4688; 011 high. 007 indeterminate.
- Scenario 21: malformed XML → 013; no 007 because Security unavailable.
- Scenario 28: no manifest window → coverage/collection expectations
  indeterminate, but direct findings still run. No 005/011.
- Scenario 29: zero events with no host activity → `trusted` + `no_events_in_window`,
  no 004.
- Scenario 30: Prefetch proves executions; audit disabled, Sysmon absent → 002.

---

## 6. Unit test requirements

### 6.1 Model and bundle

- Manifest parse: valid, missing fields, wrong types, unknown schema, duplicate
  JSON keys, NaN, oversized.
- Path validation: `..`, absolute, backslash, drive letter, ADS, reserved name,
  trailing dot/space, symlink, case-insensitive collision.
- Hash/size verification: pass, mismatch, missing file, `allow_unverified`.
- Deterministic manifest hash.
- `FactStore`: priority, conflicts, missing facts, `require` raises.

### 6.2 Ingest

For each of the 7 kinds:

- Happy path: expected event/artifact/fact counts and values.
- Empty file: zero events, source present, warning.
- Malformed record: skip + warning, other records retained.
- Encoding: BOM, UTF-16LE, invalid bytes.
- Limits: event cap, field cap, line cap.
- Timestamps: fractional 7 digits, `Z`/offset, naive (reject), invalid.
- XML: DTD/entity (reject), deep nesting (reject), missing EventID (keep),
  missing time (skip), UserData flattening.
- CSV: header/no header, quoted commas, localized header, bad row, GUID
  normalization.
- JSON: duplicate keys, NaN, wrong types, null fields.
- REG: UTF-16LE, dword/qword, whitelisted/ignored keys, continuation.
- JSONL: blank lines, bad line, missing fields, unknown keys.

### 6.3 Analyze

- Facts: source stats, suppression, activity counts, window explicit/inferred.
- Gap algorithm: boundaries, <10 events, median factor, witness requirement,
  suppression skip, cap.
- Retention/end: exactly at slack, outside slack, suppressed skip.
- Audit: 4719 add vs remove, GUID known/unknown, current-state readiness.
- Clear: 1102, 104 with known/unknown channel, subject fields.
- Service: 1100, 6006/6005, 7036 EventLog, normal shutdown alternative.
- Clock: 300 s boundary, >1 h severity, per-source aggregation.
- Corroboration: match/no-match, tolerance boundary, user matching, 3-event
  threshold, audit precondition.
- Sysmon: service stop, config change, filtered event 1, other events.
- Expectations: all three kinds, each status, missing fact, suppressed source,
  custom catalog.
- Dedupe: same key merges evidence, caps, ordering.
- Instance ID stability across input order.

### 6.4 Report

- JSON: schema, required fields, sorted keys, no NaN, no analyst/bundle
  absolute paths (host evidence paths allowed), all findings have evidence.
- Markdown: section order, escaping, no raw HTML, table integrity.
- HTML: CSP, no `<script>`, no external assets, escaping `<script>` in every
  dynamic field, `lang`, table captions, print CSS present.
- Console: no ANSI with `--no-color`, sanitization, no findings message.
- Atomic writes; refuse output inside bundle.

---

## 7. Golden tests

- Build the baseline with `make_clean_bundle(tmp_path)`; use the committed
  `tests/fixtures/bundles/clear_security/` for the clear scenario.
- Run `analyze --now 2026-11-30T12:00:00Z --format json,md,html`.
- Compare each file byte-for-byte with `tests/integration/golden/<scenario>/`.
- Include a second run and compare run1 vs run2.
- Golden files are generated by the agent once and reviewed by the supervisor;
  they are not regenerated automatically on failure (that would hide regressions).
- If a legitimate output change is approved, update the golden files in the same
  commit with a note in the report.

Golden files must not contain the analyst's/bundle's absolute paths, the agent's
username, or the current date; host-internal evidence paths are allowed.

---

## 8. Security tests

Required (see `docs/08-security.md`):

1. **XXE / external entity**: XML with `<!DOCTYPE ... SYSTEM "file:///...">` →
   reject, no file read, `LAC-EV-013`.
2. **Billion laughs / entity expansion**: reject within limits, no hang.
3. **Deep XML nesting**: reject, no recursion error.
4. **Path traversal**: `../`, absolute, drive-relative, encoded traversal,
   symlink, junction/reparse; all exit 3.
5. **Case collision**: `A.xml`/`a.xml` in manifest → exit 3 on Windows.
6. **Oversized manifest/source/field/line**: bounded error/finding.
7. **Malformed JSON/CSV/REG/JSONL/YAML**: warning + finding, no traceback.
8. **YAML alias bomb**: safe_load + size/schema limits, no expansion.
9. **HTML injection**: hostname/user/fields containing `<script>`,
   `</td><td>`, quotes, Unicode bidi controls; assert escaped and no script.
10. **ANSI injection**: `\x1b[2J` in evidence; assert stripped in console/HTML.
11. **CSV formula injection**: strings beginning `=`, `+`, `-`, `@` must be
    escaped in reports (no CSV output, but Markdown/HTML must not execute).
12. **Report path**: output inside bundle refused; symlink target refused.
13. **Unlisted file**: ignored with warning, never parsed.
14. **Hash mismatch**: fail closed unless allowed; 014 emitted.
15. **No network**: monkeypatch `socket.socket` to raise; run analyze on a
    synthetic bundle; assert no call.
16. **No shell execution**: monkeypatch `subprocess.run`/`os.system` to raise;
    run analyze; assert no call.
17. **Zip unsupported**: a `.zip` path → exit 3 with a clear message.
18. **Duplicate JSON keys**: manifest with duplicate `sources` keys → exit 3.

Security tests must assert both the error/finding and the absence of side
effects (no file read outside root, no network, no child process).

---

## 9. Performance test

`tests/perf/test_100k_events.py` (marker `slow`):

- Generate 100k events across Security, System, Sysmon, PowerShell, with
  realistic field counts and 10k Prefetch files.
- Analyze with fixed `--now`.
- Assert wall time < 10 s on the development machine (record actual; fail only
  if > 10 s by a margin? Use a hard 20 s safety bound and report actual; the
  goal is 10 s).
- Measure Python peak with `tracemalloc`; assert < 1 GiB. On Windows, use
  `tracemalloc` only; do not add `psutil`.
- Assert the output is deterministic and all findings have evidence.
- Do not commit the generated bundle; build in `tmp_path`.

If the machine is slower, record the actual and do not silently raise the bound;
the supervisor decides. The test's purpose is to catch algorithmic regressions,
not benchmark hardware.

---

## 10. Collector tests

`tests/collector/`:

- **Dry-run** (Windows): `lacuna collect ... --dry-run` prints a plan, creates no
  files, exits 0.
- **Smoke** (Windows, no admin required): call the PowerShell script directly
  with `-Channels Application -MaxEventsPerChannel 20 -OutputDir <tmp>`; assert
  `manifest.json`, `sources/evtx-application.xml`, `channels.json`, `host.json`
  exist; `lacuna verify` exits 0.
- **Refuse overwrite**: existing `manifest.json` → collector exits non-zero and
  leaves the existing files untouched.
- **No destructive commands**: static assertion that the script contains no
  `wevtutil cl`, `Clear-EventLog`, `Remove-EventLog`, `Set-Service`,
  `Stop-Service`, `Restart-Service`, `Remove-Item` on host paths, registry
  writes, or `Invoke-Expression` on collected content. This is a guardrail, not
  a proof; A7 reviews the script.
- **Path containment**: output dir with `..`/absolute path handled by PowerShell
  resolution; writes only under the resolved output.
- **Manifest hashes**: independently hash every source and compare.
- **Partial channel**: request a nonexistent channel; manifest records
  `channel_not_found`; exit 0 if manifest written.

Non-Windows: skip with a clear reason. Do not require elevation; Security channel
tests are manual.

---

## 11. Determinism checks

- Two `analyze` runs with the same `--now` produce byte-identical JSON/MD/HTML.
- Shuffling source insertion order produces identical findings/instance IDs
  (ingest sorts).
- Shuffling event order produces identical output (events sorted).
- A report generated on Windows and Linux with the same bundle/`--now` is
  byte-identical (no path separators, locale, or line-ending differences).
- `report.json` uses `\n`; HTML/Markdown use `\n`.
- No timestamps other than `generated_utc` and evidence timestamps.

---

## 12. CI and commands

```bash
uv sync --dev
uv run ruff check .
uv run mypy src
uv run pytest -q
uv run pytest -q -m slow          # perf (and any slow tests)
uv run pytest -q -m windows       # Windows-only
uv run pytest --cov=lacuna --cov-report=term-missing
```

CI matrix: Ubuntu + Windows, Python 3.11 and 3.13.

**Platform note:** commands in this repository use `/tmp` in examples. On
PowerShell/Windows use `$env:TEMP` and the venv `Scripts/` directory. `uv run`
works identically. Tests must use `tmp_path`, never a hard-coded `/tmp`.

Coverage target: ≥ 85% for `model`, `ingest`, `analyze`; ≥ 80% for `report`.
Coverage is a floor, not a goal; do not add assertion-free tests to raise it.

---

## 13. Gate matrix

| Gate | Required tests | Command |
|---|---|---|
| G0 | Model, bundle verify, builders, CLI version | `pytest tests/unit/model tests/integration/cli/test_version.py -q` |
| G1 | All ingest + analyze scenarios | `pytest tests/unit/ingest tests/unit/analyze -q` |
| G2 | Report + CLI | `pytest tests/unit/report tests/integration/cli -q` |
| G3 | Security + perf + golden + full | `pytest -q && pytest -q -m slow` |
| G4 | Fresh install + README commands | manual commands in `SUPERVISOR.md` |
| G5 | Full final | `pytest -q && ruff check . && mypy src` |

---

## 14. Test data rules

- Synthetic hosts: `WS-01`, `WS-02`, `DC-01`.
- Synthetic users: `analyst`, `administrator`, `SYSTEM`, `LOCAL SERVICE`.
- Synthetic SIDs: `S-1-5-21-1000000000-1000000000-1000000000-1001`.
- Synthetic paths: `C:\Users\analyst\...`, `C:\Windows\...`.
- No real IPs; use documentation ranges `192.0.2.0/24`, `2001:db8::/32`.
- No real hashes of private files; use deterministic fake hex.
- No malware; no executable content.
- Fixtures are text; commit XML/JSON/CSV/REG/JSONL only.
- Generated bundles go under `tmp_path` or a gitignored `build/` directory.

---

## 15. Definition of done for tests

- New behavior has a test that fails if the behavior regresses.
- Every finding ID appears in at least one positive scenario and one negative
  scenario.
- Malformed input tests assert no traceback and a finding/warning.
- Security tests assert no side effects.
- Golden tests are byte-stable.
- The test command was run after the last edit; its output is in the report.
- Slow tests are marked and documented; they do not run on every edit.
- No test depends on network, elevation, real evidence, time of day, locale, or
  filesystem ordering.
