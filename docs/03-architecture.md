# 03 — Architecture and Frozen Interfaces

**Status:** frozen for v0.1. A0 implements the contracts; A1/A2/A3 build against
them. Changes require supervisor approval.

---

## 1. Goals

1. **Offline, deterministic analysis** of an untrusted evidence bundle.
2. **Clear trust boundaries**: verify first, parse second, analyze third, render
   last.
3. **Parallelizable implementation**: source parsers, analyzers, and report
   writers are independent behind frozen protocols.
4. **Boring, testable Python**: stdlib first; three runtime dependencies; no
   database, server, async runtime, or plugin loader.
5. **Safe failure**: one malformed source degrades that source; it does not abort
   the investigation.
6. **Portable artifacts**: a bundle and a report are self-contained.

Non-goals: binary parsers, streaming over unbounded data, incremental analysis,
persistent state, multi-user access, network services. See
`docs/09-roadmap.md`.

---

## 2. System context

```mermaid
flowchart LR
    H[Windows host] -->|read-only exports| C[lacuna collect<br/>PowerShell 5.1]
    C --> B[(Lacuna bundle<br/>files + manifest)]
    E[Existing exports<br/>EVTX XML / auditpol / JSON] --> B
    B --> V[verify<br/>paths, hashes, schema]
    V --> I[ingest<br/>7 source kinds]
    I --> F[facts + event index]
    F --> X[expectations]
    F --> A[integrity / gap / corroboration]
    X --> R[findings + coverage]
    A --> R
    R --> O[JSON / Markdown / HTML]
```

The analyzer never contacts the host. The collector never analyzes. A bundle can
be produced by the bundled collector or by another tool that follows
`docs/04-bundle-format.md`.

---

## 3. Component view

```mermaid
flowchart TB
    subgraph CLI
      cli[cli.py]
      collect[collect.py]
    end
    subgraph Core
      model[model/*]
      security[security/*]
      util[util/*]
    end
    subgraph Ingest
      base_i[ingest/base.py]
      parsers[7 concrete parsers]
      orch[ingest/orchestrator.py]
    end
    subgraph Analyze
      base_a[analyze/base.py]
      facts[analyze/facts.py]
      integ[analyze/integrity.py]
      exp[analyze/expectations.py]
      corr[analyze/corroboration.py]
      cov[analyze/coverage.py]
      eng[analyze/engine.py]
    end
    subgraph Report
      base_r[report/base.py]
      jsonr[json_report.py]
      md[markdown.py]
      html[html.py]
    end
    cli --> model
    cli --> orch
    cli --> eng
    cli --> base_r
    collect --> model
    orch --> base_i
    base_i --> parsers
    parsers --> model
    parsers --> security
    eng --> base_a
    eng --> facts
    eng --> integ
    eng --> exp
    eng --> corr
    eng --> cov
    facts --> model
    base_r --> model
    jsonr --> base_r
    md --> base_r
    html --> base_r
    model --> security
    model --> util
```

**Dependency rules (enforced by review, not an import linter in v0.1):**

- `model` imports only stdlib, `security`, and `util`.
- `security` and `util` import only stdlib (plus `defusedxml` in `safe_xml`).
- `ingest` imports `model`, `security`, `util`; never `analyze`, `report`, or
  `cli`.
- `analyze` imports `model`, `security`, `util`, and the YAML catalog; never
  concrete parsers, report writers, or CLI.
- `report` imports `model`, `util`, and Jinja2; never `analyze`, `ingest`, or
  CLI.
- `cli` imports everything and is the only place that orchestrates I/O.
- `collect` imports stdlib and `model` only for manifest types; it never imports
  `analyze`.

---

## 4. Repository layout

```text
pyproject.toml
uv.lock
.gitignore
.github/workflows/ci.yml
src/lacuna/
  __init__.py
  __main__.py
  cli.py
  collect.py
  errors.py
  catalog/
    expectations.yaml
  model/
    __init__.py
    bundle.py
    events.py
    artifacts.py
    facts.py
    ingest.py
    findings.py
    report.py
  ingest/
    __init__.py
    base.py
    registry.py
    orchestrator.py
    evtx_xml.py
    auditpol_csv.py
    channels_json.py
    host_json.py
    file_listing_json.py
    reg_text.py
    jsonl_events.py
  analyze/
    __init__.py
    base.py
    facts.py
    inventory.py
    integrity.py
    expectations.py
    corroboration.py
    coverage.py
    engine.py
    findings_catalog.py
  report/
    __init__.py
    base.py
    json_report.py
    markdown.py
    html.py
    templates/
      report.html.j2
  security/
    __init__.py
    limits.py
    paths.py
    safe_xml.py
    text.py
  util/
    __init__.py
    hashing.py
    ids.py
    time.py
tests/
  conftest.py
  fixtures/
    builders.py
    bundles/
      clean_minimal/
      clear_security/
    ingest/
    analyze/
  unit/
    model/
    ingest/
    analyze/
    report/
    security/
  integration/
    cli/
    golden/
    collector/
  perf/
  security/
collector/
  LacunaCollect.ps1
  README.md
  tests/
    smoke.ps1
```

`docs/`, `agents/`, `reports/`, `STATE.md`, and `SUPERVISOR.md` are outside the
package.

---

## 5. Data flow

```mermaid
sequenceDiagram
    participant CLI
    participant B as load_bundle
    participant I as ingest_bundle
    participant E as analyze_bundle
    participant W as write_reports
    CLI->>B: path, limits
    B-->>CLI: LoadedBundle (verified) or exit 3
    CLI->>I: LoadedBundle, limits
    I-->>CLI: IngestedBundle (events, artifacts, facts, warnings)
    CLI->>E: LoadedBundle, IngestedBundle, AnalysisOptions
    E->>E: build facts, index, inventory
    E->>E: expectations + direct analyzers
    E->>E: dedupe, coverage, report model
    E-->>CLI: AnalysisReport
    CLI->>W: report, out_dir, formats
    W-->>CLI: paths
```

1. **Verify** paths, schema, hashes, sizes, symlinks, duplicate IDs. Fail closed.
2. **Ingest** each source independently. Parser errors become warnings and
   `LAC-EV-013`, not process aborts.
3. **Build facts** (inventory) from parsed sources: source stats, suppression,
   activity, configuration, bundle/window.
4. **Evaluate expectations** and run direct analyzers. Both read facts and the
   event index; neither writes global state.
5. **Finalize** findings: dedupe, instance IDs, severity/confidence ordering,
   per-type caps.
6. **Assess sources** from facts + finding trust effects.
7. **Build coverage** from capabilities and findings.
8. **Render** JSON, Markdown, HTML. Writers are pure functions returning strings;
   the CLI writes atomically.

---

## 6. Frozen interfaces

These signatures are the contract. A0 creates them; A1/A2/A3 implement against
them. Type annotations are normative. `datetime` values are timezone-aware UTC.

### 6.1 `model/events.py`

```python
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, Mapping

@dataclass(frozen=True, slots=True)
class TimeWindow:
    start_utc: datetime | None
    end_utc: datetime | None
    explicit: bool

@dataclass(frozen=True, slots=True)
class EvidenceEvent:
    event_uid: str
    source_id: str
    source_kind: str
    timestamp_utc: datetime
    timestamp_raw: str
    channel: str | None
    provider: str | None
    event_code: int | None
    record_id: int | None
    record_uid: str
    computer: str | None
    user_sid: str | None
    user_name: str | None
    fields: Mapping[str, str]
    raw_ref: str
    parse_confidence: float = 1.0

@dataclass(frozen=True, slots=True)
class ParseWarning:
    source_id: str
    code: str
    message: str
    raw_ref: str | None
    severity: Literal["info", "warning", "error"]

@dataclass(frozen=True, slots=True)
class SourceStats:
    source_id: str
    events: int
    artifacts: int
    first_utc: datetime | None
    last_utc: datetime | None
    parse_errors: int
    warnings: int

class EventIndex:
    @classmethod
    def build(cls, events: tuple[EvidenceEvent, ...]) -> "EventIndex": ...
    def by_source(self, source_id: str) -> tuple[EvidenceEvent, ...]: ...
    def by_channel(self, channel: str) -> tuple[EvidenceEvent, ...]: ...
    def by_code(self, event_code: int) -> tuple[EvidenceEvent, ...]: ...
    def count(
        self,
        *,
        channel: str | None = None,
        event_code: int | None = None,
        start: datetime | None = None,
        end: datetime | None = None,
    ) -> int: ...
    def first(self, source_id: str) -> EvidenceEvent | None: ...
    def last(self, source_id: str) -> EvidenceEvent | None: ...
    def between(
        self,
        start: datetime,
        end: datetime,
        *,
        exclude_source: str | None = None,
    ) -> tuple[EvidenceEvent, ...]: ...
```

`EventIndex` uses case-insensitive channel lookup and exact event-code lookup.
It must return tuples sorted by `(timestamp_utc, source_id, record_uid)`. Queries
are O(1) or O(log n + result); no full scans in hot loops beyond construction.

### 6.2 `model/bundle.py`

```python
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

@dataclass(frozen=True, slots=True)
class SourceRef:
    id: str
    kind: str
    path: str
    sha256: str
    size: int
    origin: str
    collected_utc: datetime
    channel: str | None
    metadata: Mapping[str, Any]

@dataclass(frozen=True, slots=True)
class IntegrityIssue:
    source_id: str | None
    code: str
    message: str
    expected: str | None
    actual: str | None

@dataclass(frozen=True, slots=True)
class Manifest:
    schema: str
    bundle_id: str
    created_utc: datetime
    tool: Mapping[str, str]
    host: Mapping[str, Any]
    window: TimeWindow | None
    sources: tuple[SourceRef, ...]
    collection: Mapping[str, Any]
    raw_sha256: str
    raw: Mapping[str, Any]

@dataclass(frozen=True, slots=True)
class LoadedBundle:
    root: Path
    manifest: Manifest
    manifest_sha256: str
    verified: bool
    integrity_errors: tuple[IntegrityIssue, ...]

def load_bundle(
    path: Path,
    *,
    verify_hashes: bool = True,
    allow_unverified: bool = False,
    limits: Limits | None = None,
) -> LoadedBundle: ...
```

Behavior:

- `path` must be a directory containing `manifest.json`.
- Invalid schema/path/duplicate IDs/unknown source kinds: raise `BundleError`
  (exit 3).
- Hash/size mismatch: collect `IntegrityIssue`; raise `IntegrityError` (exit 3)
  unless `allow_unverified=True`.
- With `allow_unverified=True`, return a bundle with `verified=False` and all
  issues; analysis emits `LAC-EV-014` and treats affected sources as unavailable.
- `manifest.raw_sha256` and `LoadedBundle.manifest_sha256` are the SHA-256 of the
  raw `manifest.json` bytes. `Manifest.raw` is the parsed JSON for provenance
  display only.
- The loader ignores files not listed in the manifest but records a warning
  (`unlisted_file`) at the CLI/report level. It never reads them.

### 6.3 `model/artifacts.py`

```python
@dataclass(frozen=True, slots=True)
class ArtifactRecord:
    artifact_id: str
    source_id: str
    kind: str                      # v0.1: "prefetch_file"
    name: str
    path: str | None
    timestamp_utc: datetime | None
    attributes: Mapping[str, str]
```

`artifact_id` is deterministic: `sha256(f"{source_id}\x1f{kind}\x1f{path or name}")[:16]`.

### 6.4 `model/facts.py`

```python
from dataclasses import dataclass
from datetime import datetime

FactValue = bool | int | float | str | datetime | tuple[str, ...] | None

@dataclass(frozen=True, slots=True)
class Fact:
    key: str
    value: FactValue
    source_id: str | None
    provenance: str
    priority: int

@dataclass(frozen=True, slots=True)
class FactConflict:
    key: str
    kept: Fact
    discarded: Fact

class FactStore:
    def get(self, key: str) -> FactValue | None: ...
    def get_fact(self, key: str) -> Fact | None: ...
    def require(self, key: str) -> Fact: ...
    def as_dict(self) -> Mapping[str, FactValue]: ...
    @property
    def conflicts(self) -> tuple[FactConflict, ...]: ...

def merge_facts(
    items: tuple[tuple[str, int, Mapping[str, FactValue]], ...],
) -> FactStore: ...
```

`items` is `(source_id, priority, facts)` in deterministic source-id order.
Higher priority wins. Ties keep the first item (lowest source id) and record a
`FactConflict`. Provenance is `source:<id>` for parser facts and
`derived:<analyzer>` for computed facts. `FactStore` is immutable.

Priorities: host JSON `30`; registry text `20`; channels JSON `20`; auditpol
`20`; event XML `10`; file listing `10`; JSONL `10`; derived facts `100` (they
override parser facts only for derived keys).

### 6.5 `model/ingest.py`

```python
@dataclass(frozen=True, slots=True)
class IngestedSource:
    ref: SourceRef
    events: tuple[EvidenceEvent, ...]
    artifacts: tuple[ArtifactRecord, ...]
    facts: Mapping[str, FactValue]
    warnings: tuple[ParseWarning, ...]
    stats: SourceStats

@dataclass(frozen=True, slots=True)
class IngestedBundle:
    bundle: LoadedBundle
    sources: Mapping[str, IngestedSource]
    events: tuple[EvidenceEvent, ...]
    artifacts: tuple[ArtifactRecord, ...]
    facts: FactStore
    warnings: tuple[ParseWarning, ...]
```

### 6.6 `ingest/base.py`

```python
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

@dataclass(frozen=True, slots=True)
class ParseContext:
    source: SourceRef
    limits: Limits

@dataclass
class ParseResult:
    events: list[EvidenceEvent] = field(default_factory=list)
    artifacts: list[ArtifactRecord] = field(default_factory=list)
    facts: dict[str, FactValue] = field(default_factory=dict)
    warnings: list[ParseWarning] = field(default_factory=list)

class Parser(Protocol):
    kind: str
    priority: int
    def parse(
        self, source: SourceRef, path: Path, ctx: ParseContext
    ) -> ParseResult: ...
```

`ingest/registry.py`:

```python
PARSERS: dict[str, Parser] = {}
def register(parser: Parser) -> None: ...
def get_parser(kind: str) -> Parser: ...
```

A1 registers concrete parsers. Unknown kind → `BundleError` at verification time
(manifest lists an unsupported kind) or `LAC-EV-013` if encountered later.

`ingest/orchestrator.py`:

```python
def ingest_bundle(bundle: LoadedBundle, *, limits: Limits) -> IngestedBundle: ...
```

- Iterate manifest sources sorted by `id`.
- Call the parser for its kind with the resolved safe path.
- Compute `SourceStats`.
- Catch parser exceptions: create an empty source, add `ParseWarning(code=
  "parser_exception", severity="error")`, and continue.
- Merge facts via `merge_facts`.

### 6.7 `analyze/base.py`

```python
@dataclass(frozen=True, slots=True)
class AnalysisOptions:
    now_utc: datetime
    gap_min_seconds: int = 21_600
    gap_median_factor: float = 10.0
    gap_min_events: int = 10
    retention_slack_seconds: int = 3_600
    clock_future_tolerance_seconds: int = 300
    corroboration_tolerance_seconds: int = 120
    min_unmatched_executions: int = 3
    max_findings_per_type: int = 50
    limits: Limits = Limits()
    catalog_path: Path | None = None

@dataclass(frozen=True, slots=True)
class AnalysisContext:
    bundle: LoadedBundle
    ingested: IngestedBundle
    window: TimeWindow
    facts: FactStore
    index: EventIndex
    options: AnalysisOptions
    warnings: tuple[str, ...]

class Analyzer(Protocol):
    id: str
    def analyze(self, ctx: AnalysisContext) -> Iterable[FindingDraft]: ...
```

### 6.8 `model/findings.py`

```python
from enum import StrEnum

class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

class FindingCategory(StrEnum):
    INTEGRITY = "integrity"
    COVERAGE = "coverage"
    CORROBORATION = "corroboration"
    CONFIGURATION = "configuration"
    COLLECTION = "collection"

class TrustEffect(StrEnum):
    SUPPRESSED = "suppressed"
    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"

@dataclass(frozen=True, slots=True)
class EvidenceRef:
    kind: str                    # "event" | "artifact" | "fact" | "source" | "integrity"
    source_id: str | None
    ref: str
    timestamp_utc: datetime | None
    label: str
    excerpt: str | None

@dataclass(frozen=True, slots=True)
class FindingDraft:
    finding_id: str
    title: str
    category: FindingCategory
    severity: Severity
    confidence: Confidence
    summary: str
    why_it_matters: str
    evidence: tuple[EvidenceRef, ...]
    facts: Mapping[str, str]
    alternatives: tuple[str, ...]
    recommendations: tuple[str, ...]
    attack: tuple[str, ...]
    references: tuple[str, ...]
    affected_sources: tuple[str, ...]
    affected_capabilities: tuple[str, ...]
    trust_effect: TrustEffect | None
    dedupe_key: str

@dataclass(frozen=True, slots=True)
class Finding(FindingDraft):
    instance_id: str
    earliest_evidence_utc: datetime | None
```

Validation: `evidence` must be non-empty for every finding. The engine raises
`AnalysisError` if a draft has no evidence (this is a programming error, not a
data condition).

### 6.9 `model/report.py`

```python
@dataclass(frozen=True, slots=True)
class ExpectationResult:
    id: str
    title: str
    status: str                  # satisfied | unsatisfied | indeterminate | not_applicable
    reason: str
    expected: str
    found: str
    finding_instance_ids: tuple[str, ...]

@dataclass(frozen=True, slots=True)
class SourceAssessment:
    source_id: str
    kind: str
    channel: str | None
    state: str                   # trusted | degraded | suppressed | unavailable
    reasons: tuple[str, ...]
    events: int
    first_utc: datetime | None
    last_utc: datetime | None
    parse_errors: int

@dataclass(frozen=True, slots=True)
class CoverageItem:
    capability: str
    state: str                   # observed | partial | blind | not_collected
    sources: tuple[str, ...]
    limits: tuple[str, ...]      # finding instance IDs
    techniques: tuple[str, ...]

@dataclass(frozen=True, slots=True)
class ReportSummary:
    sources_total: int
    sources_by_state: Mapping[str, int]
    findings_total: int
    findings_by_severity: Mapping[str, int]
    blind_capabilities: tuple[str, ...]
    top_judgments: tuple[str, ...]

@dataclass(frozen=True, slots=True)
class AnalysisReport:
    schema: str
    tool_name: str
    tool_version: str
    generated_utc: datetime
    bundle_id: str
    manifest_sha256: str
    bundle_verified: bool
    window: TimeWindow
    host: Mapping[str, Any]
    summary: ReportSummary
    sources: tuple[SourceAssessment, ...]
    findings: tuple[Finding, ...]
    expectations: tuple[ExpectationResult, ...]
    coverage: tuple[CoverageItem, ...]
    method: Mapping[str, Any]
    warnings: tuple[str, ...]
```

### 6.10 `analyze/engine.py`

```python
def analyze_bundle(
    bundle: LoadedBundle,
    ingested: IngestedBundle,
    *,
    options: AnalysisOptions,
) -> AnalysisReport: ...
```

The CLI owns `load_bundle` and `ingest_bundle` so it can print progress and map
exceptions to exit codes. The engine is pure: no I/O except reading the catalog
YAML, no wall clock, no writes.

### 6.11 `report/base.py`

```python
class ReportWriter(Protocol):
    format: str
    def render(self, report: AnalysisReport) -> str: ...

def write_reports(
    report: AnalysisReport,
    out_dir: Path,
    formats: tuple[str, ...],
    *,
    bundle_root: Path,
) -> dict[str, Path]: ...
```

- Writes `report.json`, `report.md`, `report.html` atomically (`.tmp` then
  `os.replace`).
- Refuses an `out_dir` inside `bundle_root`.
- Returns paths in the requested format order.
- JSON is UTF-8, `ensure_ascii=False`, `sort_keys=True`, indent 2, trailing
  newline.
- HTML is UTF-8, self-contained, no external assets or scripts.
- Markdown is UTF-8, deterministic.

### 6.12 `cli.py`

```python
def build_parser() -> argparse.ArgumentParser: ...
def main(argv: Sequence[str] | None = None) -> int: ...
```

`__main__.py` calls `raise SystemExit(main())`. `main` never calls
`sys.exit` itself; it returns an exit code. `argparse` usage errors exit 2 via a
custom `parser.error` path or by catching `SystemExit` in tests.

### 6.13 `errors.py`

```python
EXIT_OK = 0
EXIT_USAGE = 2
EXIT_INVALID_BUNDLE = 3
EXIT_ANALYSIS_ERROR = 4
EXIT_FINDINGS = 10

class LacunaError(Exception):
    exit_code: int = 1

class UsageError(LacunaError):
    exit_code = EXIT_USAGE

class BundleError(LacunaError):
    exit_code = EXIT_INVALID_BUNDLE

class IntegrityError(BundleError):
    exit_code = EXIT_INVALID_BUNDLE

class AnalysisError(LacunaError):
    exit_code = EXIT_ANALYSIS_ERROR
```

Parser-level errors are not raised to the CLI; they become warnings/findings.

---

## 7. Determinism and ordering

- Ingest sources in ascending `source.id`.
- Sort events by `(timestamp_utc, source_id, record_uid)`.
- Sort artifacts by `(timestamp_utc or datetime.min, source_id, artifact_id)`.
- Merge facts deterministically; record conflicts.
- Findings: dedupe by `(finding_id, dedupe_key)`, merge evidence, keep max
  severity/confidence; sort by severity desc, confidence desc, finding_id asc,
  earliest evidence asc, instance_id asc.
- Sources: sort by `source_id`.
- Expectations: sort by catalog order, then id.
- Coverage: fixed capability order.
- JSON `sort_keys=True`.
- No wall clock: `AnalysisOptions.now_utc` is the only time source. The CLI sets
  it from `--now` or `datetime.now(timezone.utc)`.
- No locale-dependent formatting: ISO 8601 UTC, `Z` suffix, microseconds
  truncated to 6 digits.
- No hash randomization dependence: never iterate a `set`/`dict` built from
  untrusted order without sorting.

---

## 8. Error handling and exit codes

| Code | Constant | Meaning | When |
|---|---|---|---|
| `0` | `EXIT_OK` | Success | Analysis completed, no `--fail-on` threshold met |
| `2` | `EXIT_USAGE` | Bad arguments | argparse; missing required flag; invalid `--format` |
| `3` | `EXIT_INVALID_BUNDLE` | Bundle invalid | Bad manifest, path escape, hash mismatch, unsupported schema |
| `4` | `EXIT_ANALYSIS_ERROR` | Internal analysis failure | Unhandled exception in engine; programming error; catalog invalid |
| `10` | `EXIT_FINDINGS` | Findings at/above `--fail-on` | Only when `--fail-on` is set |

`verify`:

- `0`: no issues.
- `3`: any integrity/schema issue; prints a table of issues.
- `--json` prints a machine-readable verification result; still exits 3 on
  failure.

`analyze`:

- On `IntegrityError`, prints the issues and exits 3 unless
  `--allow-unverified`; with that flag, emits `LAC-EV-014` and continues.
- On unknown/unreadable source, emits `LAC-EV-013` and continues.
- On catalog error, exits 4 (a broken catalog is a tool defect).
- On `--fail-on high`, exits 10 if any finding severity ≥ high.

`collect`:

- `0`: bundle created or dry-run completed.
- `2`: bad arguments.
- `4`: collector failed; no partial bundle presented as complete.
- Non-Windows: exits 2 with "collect is supported on Windows only".

---

## 9. Resource limits

Defaults in `security/limits.py`:

| Limit | Default | Enforcement |
|---|---|---|
| Manifest bytes | 1 MiB | before JSON parse |
| Source bytes | 512 MiB | before read/parse |
| Total source bytes | 2 GiB | during verification/ingest |
| Events per source | 1,000,000 | parser stops and adds a warning |
| Events total | 1,000,000 | orchestrator stops adding and adds a warning |
| Field chars | 8,192 | truncate with warning |
| Fields per event | 512 | ignore extra with warning |
| Line chars (JSONL/CSV) | 1 MiB | skip line with warning |
| Findings retained | 500 | engine cap after per-type cap |
| Evidence refs per finding | 10 | analyzer cap |
| Excerpt chars | 300 | sanitizer |
| XML nesting | 128 | safe parser rejects deeper |

CLI flags `--max-events` and `--max-source-mb` override the first two totals for
power users; the defaults are used by tests. Limits are not a security boundary
against a hostile local user with a huge disk, but they bound accidental resource
exhaustion.

---

## 10. Performance model

- **XML**: `defusedxml.ElementTree.iterparse`, clear elements after use. Do not
  build a DOM for the whole file.
- **Events**: store compact frozen dataclasses with fields maps; avoid copying
  strings; cap fields.
- **Index**: one dict by source, one by normalized channel, one by event code.
  Build once.
- **Gap detection**: sort per source, one pass. O(n log n).
- **Corroboration**: bucket by normalized basename + minute; O(n + matches).
- **Report**: one pass over findings; cap evidence.
- **Target**: 100k events, 7 sources, < 10 s, < 1 GiB RSS on the development
  machine. A 1M-event bundle may take proportionally longer; it is allowed, not
  promised.

No threads or async in v0.1. Determinism is more valuable than parallel parsing.

---

## 11. Security architecture

Trust boundaries:

1. **Bundle is untrusted input.** It may be crafted to exploit the parser, escape
   paths, exhaust memory, inject HTML, or forge provenance.
2. **Collector output is untrusted after collection.** Hashes prove integrity
   since collection, not truthfulness at collection.
3. **Host snapshot is point-in-time.** A compromised host can lie consistently.

Controls:

- `security/paths.py`: manifest path validation and safe join; reject absolute
  paths, `..`, backslashes in manifest paths, control characters, trailing
  dots/spaces, Windows reserved names, symlinks/reparse points, and path escapes.
  Case-insensitive collision check.
- `security/safe_xml.py`: `defusedxml` only; reject DTD/entities; size and depth
  limits; no network.
- `security/limits.py`: constants above.
- `security/text.py`: strip ANSI/control characters; truncate excerpts; no
  terminal escape injection.
- Report: Jinja2 autoescape for HTML; CSP meta; no scripts; escape every dynamic
  value; no external assets. Markdown escapes table pipes and backticks.
- No `eval`, `exec`, `pickle`, `yaml.load`, `subprocess` with bundle content, or
  dynamic imports from bundle data.
- Atomic writes; refuse output inside the bundle.
- Hash verification fail-closed.

Full threat model and tests: `docs/08-security.md`.

---

## 12. Extension points

| Extension | Contract | Required changes |
|---|---|---|
| New source kind | Implement `Parser`, register, add bundle docs and tests | `ingest/`, `docs/04`, tests |
| New expectation | Add YAML + facts; no code if facts exist | `catalog/expectations.yaml`, docs, tests |
| New finding | Add constant/metadata + analyzer + spec; new ID requires supervisor approval | `analyze/`, `docs/05`, tests |
| New report format | Implement `ReportWriter`; register in `write_reports` | `report/`, CLI, tests |
| Binary EVTX parser | New parser kind `evtx_binary`; no analyzer changes | `ingest/`, deps approval, fixtures |
| Claim verification | New analyzer consuming an external claim file; no v0.1 changes | future |

Do not build a plugin loader or dynamic entry-point system in v0.1.

---

## 13. Tooling

`pyproject.toml`:

- Build backend: `hatchling`.
- `requires-python = ">=3.11"`.
- Runtime deps: `defusedxml>=0.7,<1`, `PyYAML>=6,<7`, `Jinja2>=3.1,<4`.
- Dev deps (dependency group `dev`): `pytest`, `pytest-cov`, `hypothesis`,
  `jsonschema`, `ruff`, `mypy`, `types-PyYAML`.
- Entry point: `lacuna = "lacuna.cli:main"`.
- Package data: `lacuna/catalog/*.yaml`, `lacuna/report/templates/*.j2`.
- Ruff: line length 100, target `py311`, select `E,F,I,UP,B,SIM`.
- Mypy: `python_version = "3.11"`, `disallow_untyped_defs = true`,
  `warn_return_any = true`, `no_implicit_optional = true`,
  `check_untyped_defs = true`; exclude `tests`.
- Pytest: `testpaths = ["tests"]`, `addopts = "-ra"`, markers `windows`,
  `slow`, `security`, `perf`.

CI: GitHub Actions, Ubuntu + Windows, Python 3.11 and 3.13; `uv sync --dev`,
`ruff check`, `mypy src`, `pytest -q`; Windows collector dry-run smoke.

---

## 14. Architectural decisions not to revisit

- No database. Reports are built in memory; bundles are capped.
- No async. Parsing is CPU/IO sequential; determinism and simplicity win.
- No binary parsers in v0.1. Text exports are the compatibility boundary.
- No server. The HTML report is static.
- No LLM. The analysis must be deterministic and auditable.
- No numeric trust score. States and reasons only.
- No claim-level engine in v0.1. Source trust first.

See `docs/10-decisions.md` for context and alternatives.
