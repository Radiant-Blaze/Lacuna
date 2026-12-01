# Changelog

## 0.1.0 — 2026-12-01

### Added

- Offline CLI for bundle verification, source inventory, analysis, explanations, catalogs, and collection.
- Seven source kinds: EVTX XML, audit policy CSV, channel JSON, host JSON, file-listing JSON, registry text, and normalized JSONL.
- Fourteen finding definitions and ten expectation definitions.
- JSON, Markdown, and self-contained HTML reports.
- Read-only Windows PowerShell collector with explicit partial-collection recording.
- Synthetic fixtures, deterministic goldens, security coverage, and a 100k-event performance test.

### Changed

- Initial v0.1 release surface; interfaces and report schema are documented in `docs/`.

### Security

- Bundle path, hash, size, parser, report escaping, and collector containment checks are covered by tests. See `docs/08-security.md`.

### Limitations

- No binary EVTX or registry-hive parsing.
- Manifests are not signed; hashes do not prove authenticity.
- Reports are not automatically redacted and may contain sensitive case data.
- The tool makes no compromise verdict or legal admissibility claim.
