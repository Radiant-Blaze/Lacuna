# Development

## Environment

Use Python 3.11 or newer and `uv`:

```powershell
uv sync --dev
uv run lacuna --help
```

## Checks

```powershell
uv run pytest -q -rs
uv run ruff check .
uv run ruff format --check .
uv run mypy src Lacuna
```

Tests and synthetic fixtures are under `project/tests/`. Never add real host evidence or private reports.

## Windows executable build

The Windows build uses the locked PyInstaller group and can run offline when
its packages are cached. Use new, empty output paths because the build script
refuses to overwrite existing output:

```powershell
.\scripts\release\build_windows.ps1 -Offline `
  -OutputRoot 'dist\v1.0.0\windows\refactor-validation' `
  -ReleaseRoot '.cache\release-refactor-validation'
```

The intermediate PyInstaller tree stays under ignored `dist/`. The final
bundle is assembled under the selected release root and verified with
`Verify-LacunaRelease.ps1`. The committed canonical distribution is under
`release/`; a new build must use a distinct staging release root.

Project-owned tool caches use `.cache/` (pytest, Ruff, Mypy, and Hypothesis).
Python bytecode and the virtual environment remain tool-managed and ignored in
their standard locations.

Use the [report template](./report-template.md) for milestone evidence. The
[architecture overview](../architecture/README.md) describes component
ownership; the [handbook](../handbook.md) and [roadmap](../roadmap.md) remain
authoritative.
