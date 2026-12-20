# Lacuna

**Evidence trust analysis for Windows DFIR.**

Lacuna verifies evidence bundles, assesses whether each source is intact and
covers the investigation window, evaluates what telemetry should exist, and
produces evidence-linked findings. It runs offline and complements collection,
extraction, and timeline tools. It does not decide whether a host is
compromised or clean.

## Status

Current release candidate: `1.0.0`; this is not yet publicly released.
Milestone scope and status are recorded in the
[roadmap](project/docs/roadmap.md). Windows 10 and non-English Windows UI
compatibility have not been validated. See the
[Windows distribution guide](project/docs/user/windows-portable.md) for standalone use.

## Install

Python 3.11+ and `uv` are required for development:

```powershell
uv sync --dev
```

The analyzer works offline on Windows and Linux. The read-only collector
requires Windows PowerShell 5.1. The [handbook](project/docs/handbook.md)
contains investigator guidance, product contracts, and security boundaries.

## Quick start

Verify a synthetic bundle:

```powershell
uv run lacuna verify project/tests/fixtures/bundles/clean_minimal
```

Analyze a synthetic cleared-log bundle with a fixed UTC time:

```powershell
uv run lacuna analyze project/tests/fixtures/bundles/clear_security `
  -o out --format json,md,html --now 2026-11-30T12:00:00Z
```

Open `out/report.html`. Use the finding's instance ID with
`lacuna explain out/report.json INSTANCE_ID` for its evidence and limitations.

On Windows, preview collection without writing files:

```powershell
uv run lacuna collect --out lacuna-dry-run `
  --start 2026-11-29T00:00:00Z --end 2026-11-30T00:00:00Z `
  --channels Security,System --dry-run
```

Collect only from systems you own or are authorized to examine. Some sources
require elevation. The collector records unavailable sources; it does not
change host state.

## Evidence and data handling

Trust states (`trusted`, `degraded`, `suppressed`, `unavailable`) are distinct
from coverage states (`observed`, `partial`, `blind`, `not_collected`). Every
finding cites evidence and explains what it does not establish. Missing data
is not treated as inactivity.

Hashes establish consistency with a manifest, not authenticity. Reports may
contain hostnames, usernames, SIDs, paths, and short evidence excerpts; handle
them as sensitive case data. Lacuna has no automatic redaction and makes no
legal-admissibility claim. Do not commit real evidence or private-data hashes.

## Development

```powershell
uv run pytest -q
uv run ruff check .
uv run mypy src Lacuna
```

All tests and synthetic fixtures are under [`project/tests/`](project/tests/).
The [handbook](project/docs/handbook.md) is the consolidated reference; the
[roadmap](project/docs/roadmap.md) is the only milestone plan, task board, and
backlog. Milestone evidence is under [`project/docs/history/`](project/docs/history/); the [report template](project/docs/development/report-template.md) is under development documentation.
## License

Apache-2.0. See [LICENSE](LICENSE).
