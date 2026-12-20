# Changelog

## 1.0.0 — Release candidate

- Lacuna 1.0.0 is prepared as a stable release candidate with deterministic
  offline analysis, a Windows x64 portable distribution, and synthetic
  compatibility evidence.
- Windows 11 x64, Python 3.11.16, and the standard-user en-US host configuration
  remain the evidenced support matrix. Windows 10 and non-English UI remain
  unsupported until separately tested.
- The portable distribution remains unsigned. SHA-256 archive and release
  inventories provide integrity checks, not publisher identity or authenticity.

## 0.4.0.dev0 — Development

- Added a portable Windows one-folder executable distribution with bundled
  runtime resources, release manifest, SHA-256 verification, and offline build
  support when pinned dependencies are available.
- Phase 1 is formally accepted with documented deviations: Windows 10 live
  validation and non-English Windows UI validation are waived; Windows 10
  compatibility remains unverified.

## 0.3.0.dev0 — Development

- HTML reports now include section contents navigation, links from finding
  evidence to source inventory rows, and links from expectations and coverage
  limits to their findings.
- Markdown reports now list finding instance IDs for expectation results.
- No new runtime dependency, finding ID, source kind, frozen dataclass, or
  CLI flag was added.

## 0.2.0.dev0 — Development

- Ingestion verifies that each bounded source buffer still matches the manifest
  hash before parsing, closing the verify/read replacement race.
- Collector permission failures from event-log access and audit-policy queries
  are reported as `access_denied`, not as missing channels or generic errors.
- Phase 1 remains blocked pending Windows 10 compatibility validation. Current
  collector runs passed in Windows 11 build 26100, including a restricted
  `fr-FR` user session. Phase 1 was later accepted with documented deviations;
  see the [project history](project/docs/handbook.md#project-history) and
  [current roadmap](project/docs/roadmap.md#current-status).

## 0.1.1 — Unreleased

Historical Phase 1 validation is summarized in the
[project history](project/docs/handbook.md#project-history). Windows 10 live
validation and non-English Windows UI validation were waived, not tested.

### Added

- Explicit source-specific event truncation warnings and LAC-EV-015.
- Collector per-channel `record_count`, `max_events_per_channel`, and
  `collection_truncated` metadata.

### Changed

- Aggregate event retention is bounded and deterministically keeps the earliest
  events; affected source statistics and facts describe retained events.
- Cap-dependent absence assessments are indeterminate; capped streams are not
  used for gap or cross-source disagreement findings.
- Event-limit metadata types and internal consistency are validated.
- Source reads request the observed file size plus one byte and reject size
  changes during the read, avoiding large ceiling-sized allocations for small
  sources.

---

## 0.1.0 — 2026-12-01

### Added

- Offline CLI for bundle verification, source inventory, analysis, explanations, catalogs, and collection.
- Seven source kinds: EVTX XML, audit policy CSV, channel JSON, host JSON, file-listing JSON, registry text, and normalized JSONL.
- Fourteen finding definitions and ten expectation definitions.
- JSON, Markdown, and self-contained HTML reports.
- Read-only Windows PowerShell collector.
- Synthetic fixtures, deterministic goldens, security coverage, and a 100k-event performance test.

### Changed

- Initial v0.1 release surface; interfaces and report schema are documented in
  the [handbook](project/docs/handbook.md).

### Security

- Bundle path, hash, size, parser, report escaping, and collector containment
  checks are covered by tests. See the handbook's
  [security section](project/docs/handbook.md#security).

### Limitations

- No binary EVTX or registry-hive parsing.
- Manifests are not signed; hashes do not prove authenticity.
- Reports are not automatically redacted and may contain sensitive case data.
- The tool makes no compromise verdict or legal admissibility claim.
