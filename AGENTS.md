# Lacuna Agent Operating Guide

This file defines the shared rules for work in this repository. Product
contracts and operating guidance are in the [handbook](project/docs/handbook.md);
milestone scope, status, acceptance checks, and backlog are in the
[roadmap](project/docs/roadmap.md). These are the only canonical project
guidance files. Do not recreate per-milestone assignment or prompt files.

## Before changing files

1. Read this guide, the handbook, the roadmap, and the
   [report template](project/docs/development/report-template.md) when needed.
2. Record `git status --short --untracked-files=all`, the branch, and `HEAD`.
   Preserve all existing staged, unstaged, untracked, and ignored work.
3. Confirm the selected task's scope and its preceding gate in the roadmap.
   Do not begin downstream work while a prerequisite gate is failing.
4. Inspect existing implementations and tests before editing. Change only
   what the task requires.

## Product and evidence principles

Lacuna is an offline evidence-trust layer for Windows DFIR bundles. It verifies
integrity, assesses sources and coverage, evaluates evidence expectations, and
produces explainable findings. It is not a timeline viewer, EDR, live-response
tool, compromise verdict, or claim-verification system.

- Every finding cites evidence. Missing or malformed data is never a clean
  result; insufficient evidence remains indeterminate.
- Use synthetic fixtures only. Never commit real host data, personal data,
  private-data hashes, credentials, or reports containing sensitive evidence.
- The analyzer makes no network calls and never executes bundle content.
  Collection is read-only and writes only inside its requested output folder.
- Output is deterministic for the same inputs and fixed `--now`. Sort data
  before serialization and do not read wall-clock time in analyzers or writers.
- Frozen public models, signatures, schemas, source-kind strings, finding IDs,
  CLI flags, exit codes, and report behavior require owner approval to change.
- A software failure blocks the task; fix it and rerun the failing check.
  Environmental skips remain skips and do not prove support.
- Do not add runtime dependencies without approval. Use Python `>=3.11`, `uv`,
  and the repository's existing tooling.
- Do not commit, push, tag, publish, sign, or deploy without explicit
  authorization.

## Repository map

| Path | Responsibility |
|---|---|
| `Lacuna/` | Application initialization, CLI entry point, and command workflows |
| `src/lacuna/model/` | Bundle and domain data structures |
| `src/lacuna/ingest/` | Bounded source parsers |
| `src/lacuna/analyze/`, `src/lacuna/catalog/` | Evidence assessment and expectations |
| `src/lacuna/report/` | JSON, Markdown, HTML, and templates |
| `src/lacuna/security/`, `src/lacuna/util/` | Shared safety and deterministic primitives |
| `collector/` | Read-only Windows PowerShell collector |
| `packaging/windows/`, `scripts/release/` | Packaging and release tooling |
| `project/tests/` | All tests and synthetic fixtures |
| `project/docs/handbook.md` | Product, contract, user, and contributor reference |
| `project/docs/roadmap.md` | Canonical milestones, task scopes, status, gates, and backlog |
| `project/docs/architecture/` | Architecture and component boundaries |
| `project/docs/development/` | Development instructions and report template |
| `project/docs/user/` | Installation and CLI guidance |
| `project/docs/history/` | Historical milestone and audit evidence |

Tests remain outside `src/`. Pytest discovers them under `project/tests/`;
shared builders and synthetic bundles live under `project/tests/fixtures/`.

## Work and validation

The roadmap gives the ordered V05–V10 milestones and the separate post-v1
read-only audit. Use its task scope and acceptance commands. Run focused tests
for changed behavior and directly affected integration tests. At V10, run the
complete candidate gate once after the last implementation change. The
post-v1 audit is separate and read-only.

For code tasks, run the narrowest applicable tests first, then the required
roadmap checks. At minimum, preserve the repository's standard checks:

```powershell
uv run pytest -q
uv run ruff check .
uv run mypy src Lacuna
```

Record exact commands, outputs, skips, and environment in the required report.
Do not claim a platform, benchmark, or release property beyond the evidence.
The human maintainer owns roadmap status and acceptance; do not mark your own
gate accepted.
