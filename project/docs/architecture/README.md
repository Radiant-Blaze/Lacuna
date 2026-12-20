# Lacuna architecture

## Runtime layers

- [`Lacuna/`](../../../Lacuna/) contains the application-facing command-line
  parser, command workflows, and module startup. The installed `lacuna`
  console command and `python -m Lacuna` resolve to the same
  `Lacuna.cli:main` function.
- [`src/lacuna/`](../../../src/lacuna/) contains reusable product logic:
  bundle models, bounded ingestion, evidence analysis, catalog data, report
  writers, security primitives, and collection integration.
- [`collector/`](../../../collector/) contains the read-only Windows PowerShell collector. It writes only to the requested output directory.
- [`packaging/windows/`](../../../packaging/windows/) and [`scripts/release/`](../../../scripts/release/) define the Windows executable build and release verification flow.
- [`project/tests/`](../../tests/) is the only test tree. Fixtures are synthetic and shared builders are under `project/tests/fixtures/`.

## Dependency direction

The CLI layer depends on the core `lacuna` package. Core modules do not import the application layer. Report templates and the expectation catalog are packaged as core resources. The collector script is included as a runtime data file for the packaged application.

```text
User command
  └─ Lacuna.cli / Lacuna.cli_commands
       └─ src/lacuna (model → ingest → analyze → report)
            ├─ catalog and report templates
            └─ collector integration → collector/LacunaCollect.ps1
```

## Boundaries

Lacuna analyzes offline Windows-host bundles and produces explainable, evidence-linked findings. The analyzer makes no network calls and never executes bundle content. It is not an EDR, live-response service, timeline viewer, compromise verdict, or claim-verification system. Collection is read-only and is separate from bundle analysis.

See the [handbook](../handbook.md) for product contracts and the [roadmap](../roadmap.md) for current milestone status and validation evidence.
