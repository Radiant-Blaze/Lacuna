# R1 Independent Post-refactor Acceptance Review

**Review date:** 2026-12-20  
**Recommendation:** `ACCEPT WITH DEVIATIONS`  
**Formal acceptance:** Not granted; maintainer decision remains required  
**Review scope:** Repository and committed Windows x64 release at exact baseline

This is an independent, read-only review. No pre-existing source,
documentation, or committed release artifact was changed. This new report is
uncommitted in the temporary detached review worktree and has not been copied
to `main`.

## 1. Exact Git baseline

Main checkout before review:

- Branch: `main`
- HEAD: `c9a25e6e76103ee87212448366c962d77f14c9c8`
- `git status --short --untracked-files=all`: empty
- `git submodule status`: no submodules declared
- `project/docs/history/post-refactor-baseline.md`: present

The required HEAD matched exactly. The expected worktree was clean. A separate
detached worktree was created at
`C:\Users\Sakura Hanabi\AppData\Local\Temp\lacuna-r1-c9a25e6` and confirmed
at the same commit with empty initial status. It has 232 tracked paths. All
review commands and generated build/test outputs were confined to this
temporary checkout (generated files are ignored there). The main checkout
remained unchanged and clean at the end.

`uv sync --dev` succeeded from that checkout, built and installed
`lacuna-dfir` from the checked-out source, and used the committed lockfile.
The environment had an unrelated `VIRTUAL_ENV` set; `uv` warned that it did
not match the review checkout and ignored it, creating the checkout's own
`.venv`. Thus the repository's installed package was built from this exact
worktree, not from the unrelated active environment.

## 2. Clean-checkout and source-to-release provenance

The release manifest records source revision `17eeb8f574e4` and
`source_tree_dirty: true`.

Verified facts:

- `17eeb8f574e4` exists as commit
  `17eeb8f574e46346401388314a0f627747c118fe`, dated 2026-12-01, message
  `feat: complete Phase 4 and modernize repository`.
- The recorded revision has `src/lacuna/cli.py` and its console entry point
  is `lacuna.cli:main`. The reviewed commit has `Lacuna/cli.py`,
  `Lacuna/__main__.py`, and console entry point `Lacuna.cli:main`.
- The packaging spec at R1 analyzes `Lacuna/__main__.py`. The app package
  move and packaging input changes are subsequent committed changes.
- The collector embedded in the committed release has SHA-256
  `00897870dd63a9675adca8e8498ebb87b066929b`, identical to the current
  `collector/LacunaCollect.ps1`. At revision `17eeb8f574e4`, that file hashes
  to `f3fd37ad598c979b7600699613f777c2d3b687e5`. Therefore the release
  contains at least collector code absent from the recorded commit tree.
- A clean offline build from R1 produced a 42-file release manifest with
  `source_revision: c9a25e6e7610` and `source_tree_dirty: false`; its
  executable ran the CLI and verified the synthetic fixture.
- That independently built executable was 3,703,131 bytes; the committed
  executable is 3,702,889 bytes. The newly built ZIP hash was
  `1fe12fb7819ae4d0908e27859935e3f4b953d510a04c4cc3dcaf8652d11f76be`,
  different from the committed ZIP hash. No byte-for-byte reproducibility is
  claimed.

The `dirty` flag accurately warns that the recorded Git revision is not a
complete source snapshot, but the manifest does not identify or hash the
dirty source changes or bind them to the executable. It is not sufficient to
establish the exact source provenance of the committed release. The historical
release may have been built from a working tree containing the subsequent
collector and app changes, but the exact build tree cannot be reconstructed
from the manifest alone. Current source can produce a working distribution
with the tested CLI behavior; that is functional reproduction, not proof
that it is byte- or source-equivalent to the committed artifact.

**Classification:** `INFORMATIONAL` for application functionality;
`FAIL` for the stronger claim that existing release metadata establishes
exact source-to-binary provenance. No release file was altered.

## 3. Security and path handling

Static review covered `src/lacuna/security/paths.py`, bundle loading and
ingestion, report output, collector output validation, and
`scripts/release/windows_release.py`.

Evidence in the implementation:

- Manifest source paths reject empty/control-containing values, absolute and
  drive paths, backslashes, empty/dot/parent components, alternate data
  streams, trailing dots/spaces, and reserved Windows device names.
- `safe_join` checks path components for symlinks/reparse points, resolves
  the candidate, and enforces containment below the bundle root.
- Bundle loading checks the manifest and source sizes, total byte limits,
  regular-file status, source hashes, duplicate/case-fold collisions, and
  source path integrity. Ingestion rechecks safe path resolution.
- Report generation rejects output inside the bundle and checks output and
  target symlinks/non-regular files before writing.
- Release verification checks the release tree for reparse points, path
  traversal, duplicate/unexpected files, bounds, sizes, and SHA-256 values.
- No archive bundle extraction implementation was found; ZIP bundles are
  explicitly unsupported. Release ZIP creation/verification is a separate
  code path.

No static traversal defect was identified. There is a residual check/use race
for filesystem entries in a concurrently writable bundle: the code checks
path components, then later calls `stat`/opens the path by name for hashing
and parsing rather than holding one verified file handle throughout. Report
output similarly validates paths before later writes. This review did not
demonstrate exploitation; the concern applies when another process can mutate
the same directories concurrently. The tests do not establish race resistance.

**Classification:** `PASS` for static traversal, containment, bounds, and
release manifest controls covered by executed tests and code inspection;
`BLOCKED` for symlink/reparse runtime behavior below; `INFORMATIONAL` for
the untested concurrent filesystem race condition. No real evidence was used.

## 4. Symlink/reparse-point tests

Exact command:

```text
uv run pytest -q -rs project/tests/packaging/test_windows_release.py::test_release_manifest_rejects_reparse_points project/tests/security/test_paths.py::test_symlinked_source_is_rejected_without_reading_outside_bundle project/tests/unit/model/test_paths.py::test_safe_join_rejects_symlink_outside_root
```

Result: `3 skipped in 0.87s`.

- Release verifier test: symlink creation failed with Windows
  `WinError 1314` (“A required privilege is not held by the client”).
- Security path test: skipped because symlink creation is unavailable.
- Core `safe_join` test: skipped because the operating system does not
  permit symlink creation.

These behaviors remain unverified on this runner. No privilege setting or
test was weakened to force a pass. A suitably privileged Windows runner is
needed to execute them.

## 5. Regression and packaging validation

Commands ran in the clean detached checkout. The exact project tests used the
checkout's `.venv` created by `uv sync --dev`; `uv` printed a warning about
and ignored an unrelated inherited `VIRTUAL_ENV` value.

| Command | Result |
|---|---|
| `uv sync --dev` | passed; created local environment and installed source package from checkout |
| `uv run pytest -q -rs` | **247 passed, 3 skipped in 72.44s** |
| `uv run ruff check .` | passed, all checks passed |
| `uv run ruff format --check .` | passed, 140 files already formatted |
| `uv run mypy src Lacuna` | passed, no issues in 62 source files |
| `uv run lacuna version` | `lacuna 1.0.0` |
| `uv run lacuna --help` | passed; lists version, verify, sources, analyze, explain, catalog, collect |
| `uv run lacuna verify project/tests/fixtures/bundles/clean_minimal` | passed; 10/10 sources verified |
| `uv run lacuna analyze project/tests/fixtures/bundles/clear_security -o .cache/r1-analysis-output --format json,md,html --now 2026-11-30T12:00:00Z` | passed; emitted JSON, Markdown, and HTML; one synthetic critical finding |
| `uv run lacuna collect --out .cache/r1-collector-dry-run-must-not-exist --start 2026-11-23T00:00:00Z --end 2026-11-30T00:00:00Z --dry-run` | passed; reported no files written and output path stayed absent |
| `uv build --offline --out-dir .cache/r1-distributions` | passed; built sdist and wheel |
| `uv run --offline --group packaging pyinstaller --version` | passed; PyInstaller 6.22.3 |
| `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\scripts\release\build_windows.ps1 -Offline -OutputRoot 'dist\r1-verification' -ReleaseRoot '.cache\r1-release-verification'` | passed; built fresh one-folder distribution and ZIP |

The generated wheel contained 10 application Python modules, 52 core Python
modules, and the packaged collector. The sdist contained the application CLI
and core analysis module. The clean-checkout PyInstaller output passed its
42-file release verifier, returned `lacuna 1.0.0`, verified the clean
synthetic bundle, and its `lacuna.cmd version` returned success. Its ZIP
sidecar matched the generated ZIP. These were newly generated temporary
artifacts; the committed release was not rebuilt or changed.

The committed release was also tested directly:

- `release/Lacuna/Verify-LacunaRelease.ps1 -ReleaseDirectory
  .\release\Lacuna`: passed, 42 manifest-listed files.
- `release/Lacuna/Lacuna.exe version`: `lacuna 1.0.0`.
- `release/Lacuna/Lacuna.exe verify` on `clean_minimal`: passed, 10/10
  sources verified.
- `release/Lacuna/Lacuna.exe analyze` on `clear_security`: passed and wrote
  all three synthetic report formats in the ignored `.cache` output.
- The committed `lacuna.cmd --help` returned exit 0.
- The committed executable's collector dry-run returned success and wrote no
  output directory.
- SHA-256 of `release/Lacuna-1.0.0-win-x64.zip` matched its sidecar:
  `64ee968eca2faedbfe5fc538ac6cd7421a13b181afcd563bf869a23aeb3c5e5b`.

No Sandbox test ran. No live collector run ran. The test skips were exactly
the three privilege-blocked symlink/reparse cases above.

## 6. Architecture review

- `Lacuna/` contains application parser, entry point, and command workflows.
- `src/lacuna/` contains the reusable core; no imports from `Lacuna/` were
  found in core modules.
- `pyproject.toml`, the console script, `python -m Lacuna`, and PyInstaller
  spec all point to the current application package.
- Tests and synthetic fixtures are centralized under `project/tests/`.
- Package templates/catalog/collector data are included in wheel and frozen
  distribution checks.
- No circular dependency or duplicate CLI implementation was identified.

Maintainability concern: CLI modules combine validation, orchestration,
presentation, and command error handling. Current integration tests cover
the CLI and no concrete regression was found; splitting modules is not
required by this review.

## 7. Documentation review

The handbook, development guide, architecture overview, portable user guide,
and roadmap describe the current top-level application/core/test/docs layout.
The roadmap has separate implementation, validation, and formal disposition
columns. Formal V05–V10 dispositions remain unchanged.

The V08 historical scope line still names `src/lacuna/cli_commands/`; the
current command package is `Lacuna/cli_commands/`. Because V08's scope is
historical and completed, this was treated as an historical path reference,
not a current build instruction. Other old source paths in reports are
historical records.

The portable guide matches the observed executable, launcher, archive, and
manifest behavior. It documents Windows 11 x64 evidence and does not claim
Windows 10 support. It does not resolve the release manifest's dirty-tree
provenance gap.

## 8. Finding classifications

| Domain | Classification | Finding |
|---|---|---|
| Functional correctness | `PASS` | Full suite and current/rebuilt CLI smoke paths passed on this Windows 11 runner. |
| Functional correctness | `BLOCKED` | Live collector execution was not performed; dry-run and mocked/offline tests do not establish host collection behavior. |
| Security | `PASS` | Static traversal checks, bounded bundle validation, and release verifier behavior passed available tests and inspection. |
| Security | `BLOCKED` | Three symlink/reparse-point tests skipped due WinError 1314 / unavailable symlink privileges. |
| Security | `INFORMATIONAL` | Check/use races remain possible if another process can mutate a bundle or output path concurrently; exploitation was not tested. |
| Provenance | `FAIL` | Manifest names an existing but older source commit and says the source tree was dirty; it does not identify the dirty changes. Embedded collector hash differs from that revision. Exact source provenance is not established. |
| Provenance | `PASS` | Committed release file manifest and ZIP checksum are internally consistent; this proves integrity against the committed checksums, not publisher/source authenticity. |
| Compatibility | `PASS` | Clean source and committed executable/package checks passed on Windows 11 build 26300. |
| Compatibility | `BLOCKED` | Windows 10, non-English UI, other Windows builds, and live elevated/standard collection cells were not established by this review. |
| Maintainability | `PASS` | App/core/test/doc ownership is clear and current package entry points resolve to the new layout. |
| Maintainability | `INFORMATIONAL` | V08 roadmap scope retains a historical old CLI path; it is not a current command/build reference. |

## 9. Known limitations

- Release metadata is insufficient to identify the exact dirty source tree
  used to produce the committed executable. A clean source build runs but is
  not byte-identical to the existing release.
- The three symlink/reparse tests remain unverified on this Windows token.
- Static security review does not prove resistance to concurrent path
  replacement races.
- No Windows Sandbox, live collection, Windows 10, or non-English UI
  validation was performed.
- Checksums validate artifact consistency only when the checksum source is
  trusted. The application is unsigned, and this review did not establish
  publisher identity or byte-for-byte reproducibility.

## 10. Overall recommendation

**Recommendation: `ACCEPT WITH DEVIATIONS`.**

The exact clean baseline passes the complete applicable Python suite, Ruff,
Mypy, current-source wheel/sdist builds, a fresh offline PyInstaller build,
the committed release verifier/checksum, and synthetic CLI verification,
analysis, and collector dry-run. The structural boundaries and documented
layout are supported by the checked source and packaging configuration.

The deviations are material and explicit: three link/reparse tests could not
execute; the release artifact's exact source provenance cannot be
established; and live collector/platform compatibility remains unverified.
This recommendation supports the current repository structure and observed
functionality only. It is **not a recommendation to publicly distribute the
existing release as source-authenticated**, and it does not replace the
maintainer's formal acceptance decision.

## 11. Outstanding maintainer decisions

1. Decide whether exact source-to-binary provenance is required before
   accepting the existing Windows release for any public distribution. The
   current manifest is insufficient for that claim.
2. Provide or authorize a Windows runner capable of creating symlinks/reparse
   points so the three blocked tests can be completed.
3. Decide whether to authorize live collector validation and, if so, specify
   an isolated host and permitted evidence scope. No live host data was
   collected in this review.
4. Record formal R1/repository acceptance separately; this report is only a
   recommendation and does not change V05–V10 dispositions.
