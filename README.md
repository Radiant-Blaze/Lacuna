# Lacuna

**Evidence trust analysis for Windows DFIR.**

Lacuna checks whether a Windows evidence bundle can support a reliable timeline: whether sources were collected and intact, covered the investigation window, and should contain evidence given the available configuration and activity. It runs offline, verifies bundle hashes, inventories sources, evaluates expectations, and emits evidence-linked findings. It complements extraction and timeline tools; it does not replace them.

## Status: v0.1.0

The implemented v0.1 surface supports seven source kinds, 14 finding types, 10 expectations, three report formats (JSON, Markdown, and self-contained HTML), and a read-only PowerShell collector for Windows. Findings describe evidence limits and collection state; they do not claim compromise or intent.

## Install

Python 3.11 or newer is required. For development:

```powershell
uv sync --dev
```

For an installable wheel, build and install the v0.1.0 artifact with:

```powershell
uv build
python -m pip install dist/lacuna_dfir-0.1.0-py3-none-any.whl
```

The analyzer runs on Windows and Linux. The collector requires Windows PowerShell 5.1 and Windows event sources.

## Quickstart

From the repository root, verify the synthetic bundle:

```powershell
uv run lacuna verify tests/fixtures/bundles/clean_minimal
```

Analyze a synthetic cleared-log bundle with a fixed UTC time:

```powershell
uv run lacuna analyze tests/fixtures/bundles/clear_security -o out --format json,md,html --now 2026-11-30T12:00:00Z
```

Open `out/report.html` in a browser. To explain the finding, use its instance ID from `out/report.json`:

```powershell
uv run lacuna explain out/report.json LAC-EV-001:1c3e85b591ca
```

On Windows, preview collection without writing files:

```powershell
uv run lacuna collect --out lacuna-dry-run --start 2026-11-29T00:00:00Z --end 2026-11-30T00:00:00Z --channels Security,System --dry-run
```

The collector is read-only and records unavailable sources. Collection may require elevation for some Windows channels. Only collect from hosts you own or are authorized to examine.

## What a report tells you

Reports show which sources were verified and parsed, which sources cover the investigation window, what expectations were evaluated, where evidence is suppressed or missing, and which events or facts support each finding. They also state what the available evidence cannot support and suggest a next collection step.

Lacuna cannot prove a host is compromised or clean, prove that host-generated telemetry is truthful, establish legal admissibility, or replace a timeline explorer. A missing event alone is not evidence that nothing happened.

## Inputs and states

The seven source kinds are EVTX XML, `auditpol /r` CSV, channel-state JSON, host-snapshot JSON, file-listing JSON (Prefetch metadata), targeted registry text exports, and normalized JSONL events. See [the bundle contract](docs/04-bundle-format.md).

| Source trust | Meaning |
|---|---|
| `trusted` | Collected, parsed, covers the assessed window, and has no integrity finding. |
| `degraded` | Present, but parsing, coverage, or integrity limits reduce its use. |
| `suppressed` | Evidence shows a source was cleared or stopped for an interval. |
| `unavailable` | Missing, unparseable, or not verified. |

Coverage is reported as observed, partial, blind, or not collected, with reasons. Expectation results can be satisfied, unsatisfied, indeterminate, or not applicable.

## Limitations and data handling

- v0.1 reads text exports; it does not parse binary EVTX files or registry hives.
- Manifests are not signed. Hashes detect changes against the manifest, not a forged bundle whose files and manifest were rewritten together.
- Reports may contain hostnames, usernames, SIDs, and host-internal paths. There is no automatic redaction.
- Findings are source-centric heuristics and can be wrong; review evidence and alternatives.
- Lacuna makes no legal admissibility claim and does not certify chain of custody.

The analyzer performs no network access or telemetry. The collector is read-only. For hostile bundles, use an isolated environment. More detail is in [known risks](docs/11-risks.md) and [the security model](docs/08-security.md).

## Development

```powershell
uv run pytest -q
uv run ruff check .
uv run mypy src
```

On Windows, the collector smoke test is in `collector/tests/smoke.ps1`. See [the user guide](docs/user-guide.md), [design notes](docs/design-notes.md), and specifications in `docs/`.

## License

Apache-2.0. See [LICENSE](LICENSE).
