# R1 remediation report

**Date:** 2026-12-20  
**Review baseline:** `c9a25e6e76103ee87212448366c962d77f14c9c8`  
**Source-build commit:** `97ce298de9fbb9d756eb2e2ed863ccff67b42766`  
**Formal acceptance:** Not granted; maintainer decision required  
**Final gate recommendation:** `ACCEPTANCE WITH DOCUMENTED SECURITY DEVIATIONS`

This report follows the independent R1 review. The original review is preserved
at [r1-acceptance-review.md](./r1-acceptance-review.md); it was copied without
content changes and its SHA-256 matched the original temporary-worktree file.
This report records later evidence separately and does not rewrite the review.

## 1. Original findings and disposition

| Original R1 finding | Current disposition |
|---|---|
| Existing release manifest names old revision `17eeb8f574e4` and says the source tree was dirty, without listing dirty changes. | Historical limitation preserved. The committed release manifest and binaries were not changed. New release tooling emits schema v2 provenance and refuses official builds from dirty trees. |
| Three symlink/reparse tests skipped because the original standard Windows token could not create symlinks. | Resolved for the exact tests: rerun under an elevated Windows token passed all three. A synthetic directory-junction alternative also exercised reparse rejection. |
| A clean PyInstaller build differed in executable size and ZIP hash from the committed release. | Repeated current clean-source builds were byte-identical on this runner. The older release differs because its source/package state predates the current app layout and collector state, and its historical source snapshot is unavailable. Cross-machine reproducibility is not established. |
| Static review raised a source verification/read race. | Refined after tracing the actual parser path: ingestion parses the bounded byte buffer that it hashes against the manifest, and existing replacement/size/removal tests fail closed. Path checks and subsequent opens still are not one atomic handle operation; a concurrent filesystem race could cause an outside read before rejection. No exploit was demonstrated. |
| Release is unsigned; checksums alone do not identify the publisher. | Signing and verification policy proposal created; it awaits maintainer approval. No certificate or signing credentials were created and nothing was signed. |

## 2. Symlink and reparse-point test investigation

The exact tests are:

| Test | Property | Implementation and expected result |
|---|---|---|
| `project/tests/packaging/test_windows_release.py::test_release_manifest_rejects_reparse_points` | Release verifier rejects a reparse point in the release tree. | `scripts/release/windows_release.py::_scan_files` and `scripts/release/Verify-LacunaRelease.ps1::Get-ReleaseFiles` must reject the release. |
| `project/tests/security/test_paths.py::test_symlinked_source_is_rejected_without_reading_outside_bundle` | A source symlink to a synthetic outside canary is rejected without returning the canary bytes. | `src/lacuna/security/paths.py::safe_join` raises `BundleError`; outside file contents remain unchanged. |
| `project/tests/unit/model/test_paths.py::test_safe_join_rejects_symlink_outside_root` | Core containment rejects a file symlink escaping the bundle root. | `safe_join` raises `BundleError`; outside canary remains unchanged. |

On the original standard-user run, the packaging test failed creating a link
with Windows `WinError 1314`, “A required privilege is not held by the client.”
The other tests skipped when `Path.symlink_to` could not create links. The
tests were not changed or weakened. Microsoft documents
`SeCreateSymbolicLinkPrivilege` as the “Create symbolic links” right and the
Win32 API's `SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE` option for supported
non-elevated callers:
[Microsoft privilege reference](https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants),
[CreateSymbolicLink flags](https://learn.microsoft.com/en-us/windows/win32/api/WinBase/nf-winbase-createsymboliclinka).

No local security setting was changed. Windows Developer Mode or a supported
CI agent may also work if the Python `Path.symlink_to` implementation uses the
unprivileged-create flag. An elevated Windows PowerShell process was launched
after the owner approved the UAC prompt; the test script verified the
Administrator role before running. Its transcript is in ignored
`.cache/r1-elevated-symlink-tests.log`. The exact elevated command was:

```powershell
.\.venv\Scripts\python.exe -m pytest -q -rs `
  project/tests/packaging/test_windows_release.py::test_release_manifest_rejects_reparse_points `
  project/tests/security/test_paths.py::test_symlinked_source_is_rejected_without_reading_outside_bundle `
  project/tests/unit/model/test_paths.py::test_safe_join_rejects_symlink_outside_root
```

The non-elevated focused command and result were:

```powershell
.\.venv\Scripts\python.exe -m pytest -q -rs `
  project/tests/packaging/test_windows_release.py `
  project/tests/security/test_paths.py::test_symlinked_source_is_rejected_without_reading_outside_bundle `
  project/tests/unit/model/test_paths.py::test_safe_join_rejects_symlink_outside_root
```

The preceding non-elevated focused run was `11 passed, 3 skipped in 6.12s`.
The elevated run of the three exact test nodes was **`3 passed in 0.68s`**.
Separately, synthetic directory junctions created with PowerShell
`New-Item -ItemType Junction -Path <link> -Target <outside>` were rejected by
both the bundle path checker and the release verifier. Static symlink escape
and outside-canary behavior is now covered by the elevated tests. Concurrent
reparse/path replacement behavior remains **UNVERIFIED**.

The implementation checks source components, then reads a bounded buffer and
hashes that same buffer before parsing it. Existing tests cover replacement,
size change, and removal between verification and ingestion. A concurrent
replacement could still cause a transient outside file read before the hash
mismatch fails closed; no such race test ran. Output path validation and later
writes are also separate filesystem operations. These are residual risks, not
demonstrated vulnerabilities.

## 3. Release source provenance

### Historical canonical release

The canonical `release/` distribution remains unchanged. Its schema `/1`
manifest still identifies revision `17eeb8f574e4` and `source_tree_dirty: true`.
The original R1 report found that the embedded collector SHA-256 was
`00897870dd63a9675adca8e8498ebb87b066929b`, while the collector at the
recorded commit hashed to `f3fd37ad598c979b7600699613f777c2d3b687e5`. The
recorded revision also predates the current `Lacuna/` application entry point.
Available Git history and manifest metadata do not reconstruct the complete
dirty build tree. No missing changes were invented. The canonical artifact's
precise source provenance remains **not established**.

### New provenance format and build guard

Release schema `lacuna.release/2` records:

- Full source commit and a dirty flag plus per-path state and SHA-256 for
  tracked/untracked modifications or deletion markers.
- UTC build timestamp, normalized build command, OS and architecture, Python
  and PyInstaller versions, and dependency inventory from the build venv.
- SHA-256 for tracked application, core, collector, packaging, lock, and
  release tooling inputs (77 entries in the validated build).
- Embedded-resource source/destination labels and source hashes.
- Per-file artifact inventory and the checksum file.

The official Windows build script requires a valid Git commit and a clean
worktree before creating output. Direct manifest creation on a dirty tree
records changed paths and hashes; it does not claim the tree is clean. The
Python and PowerShell verifiers accept legacy schema `/1` and validate schema
`/2` structure. They do not prove a binary actually contains the named source
resources: those source hashes are build-input evidence, not an independently
inspectable binding from source to executable. Artifact hashes establish
integrity only when the expected checksum is trusted.

## 4. Reproducibility investigation

The R1 clean build's executable was 3,703,131 bytes; the committed executable
was 3,702,889 bytes. In this remediation run the legacy executable's PE COFF
timestamp was `1797760675`; the new build's timestamp was `1797776106`. The
new official builder now sets `SOURCE_DATE_EPOCH` to the source commit time and
`PYTHONHASHSEED=0`. The release ZIP writer already normalizes entry timestamps,
ordering, and compression settings.

Two separate offline builds were performed from the same clean commit, each
with a fresh temporary Python environment and PyInstaller work directory:

| Artifact | Build 1 | Build 2 | Comparison |
|---|---|---|---|
| `Lacuna.exe` | 3,703,131 bytes; SHA-256 `411aa788a3be4ac83f2f3cd8b956d84ed27d9116171b8180fe4271e2a42cd3c2` | 3,703,131 bytes; same SHA-256 | Byte-identical |
| `Lacuna-1.0.0-win-x64.zip` | SHA-256 `d65fe721806f550aa595ab206616156e3f6e6948740680bee8a71bda84494d24` | same SHA-256 | Byte-identical |
| Manifest | schema `/2`, source `97ce298de9fbb9d756eb2e2ed863ccff67b42766`, clean tree | same source and clean state | Deterministic in these runs |

The older release was built from a different application layout and includes
collector content absent from its recorded commit. Its manifest is schema `/1`
and lacks a dirty-file inventory. The 242-byte executable size difference and
the ZIP hash difference therefore cannot be attributed to nondeterminism
alone; source/package content and release metadata differ. Prior R1 inspection
also found old packaged CLI module paths (`lacuna.cli`) versus current
`Lacuna.cli`, and a changed README and base-library archive ordering.

The two matching runs show byte-identical output for this source and this
Windows 11 build environment, with the fixed environment variables. They do
not prove independent-machine reproducibility or long-term reproducibility
across Python, PyInstaller, SDK, or OS updates. The existing release is not
being replaced.

## 5. Signing policy proposal

[Release security and verification](../user/release-security.md) is a proposal
awaiting maintainer approval. It describes the current unsigned release,
checksum verification, Authenticode SHA-256 signing, RFC 3161 timestamping,
signature validation, and private-key/CI protections. No certificate, signing
identity, timestamp service, private key, or production signing workflow has
been selected. The existing unsigned release remains the committed reference
until the maintainer decides whether to retain it or prepare a future
replacement.

## 6. Validation evidence

Environment: Windows 11 x64 build 26300, PowerShell, Python 3.13.17,
PyInstaller 6.22.3. Tests used synthetic fixtures only. No real host evidence,
live collector, or Sandbox test was used.

| Command | Result |
|---|---|
| `.\.venv\Scripts\python.exe -m pytest -q -rs` | **250 passed, 3 skipped in 40.89s** on the final code; all skips are symlink creation tests (WinError 1314 or OS lacks permission). |
| `.\.venv\Scripts\python.exe -m pytest -q -rs project/tests/packaging/test_windows_release.py::test_release_manifest_rejects_reparse_points project/tests/security/test_paths.py::test_symlinked_source_is_rejected_without_reading_outside_bundle project/tests/unit/model/test_paths.py::test_safe_join_rejects_symlink_outside_root` under an elevated Windows PowerShell token | **3 passed in 0.68s**; administrator role was verified by the elevated runner script. |
| `.\.venv\Scripts\python.exe -m ruff check .` | Passed: all checks passed. |
| `.\.venv\Scripts\python.exe -m ruff format --check .` | Passed: 143 files already formatted on the final check. |
| `.\.venv\Scripts\python.exe -m mypy src Lacuna scripts/release/windows_release.py` | Passed: no issues in 63 source files. |
| `uv build --offline` | Passed: built `dist/lacuna_dfir-1.0.0.tar.gz` and `dist/lacuna_dfir-1.0.0-py3-none-any.whl`. |
| `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\scripts\release\build_windows.ps1 -Offline -OutputRoot 'dist\r1-remediation-build' -ReleaseRoot 'dist\r1-remediation-portable'` | Passed; clean-source v2 release, 42 files, ZIP produced. |
| `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\scripts\release\build_windows.ps1 -Offline -OutputRoot 'dist\r1-remediation-build-2' -ReleaseRoot 'dist\r1-remediation-portable-2'` | Passed; second fresh offline build; executable and ZIP matched build 1 byte for byte. |
| The build script with `-OutputRoot '.\dist\r1-dirty-guard-output' -ReleaseRoot '.\dist\r1-dirty-guard-release'` while this report was uncommitted | Expected rejection: `Official Windows release builds require a clean Git worktree.` Exit 1; neither output path was created. |
| `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\dist\r1-remediation-portable\Lacuna\Verify-LacunaRelease.ps1 -ReleaseDirectory .\dist\r1-remediation-portable\Lacuna` | Passed: 42 files, Lacuna 1.0.0. The corresponding command against `dist\r1-remediation-portable-2\Lacuna` also passed. |
| `.\dist\r1-remediation-build\Lacuna\Lacuna.exe version` | `lacuna 1.0.0`. |
| `.\dist\r1-remediation-build\Lacuna\Lacuna.exe verify .\project\tests\fixtures\bundles\clean_minimal` | Passed: 10/10 sources verified. |
| `.\dist\r1-remediation-build\Lacuna\Lacuna.exe analyze .\project\tests\fixtures\bundles\clear_security --out .\.cache\r1-remediation-analysis --format json,md,html --now 2026-11-30T12:00:00Z` | Passed; wrote JSON, Markdown, and HTML; one synthetic critical finding. |
| `.\dist\r1-remediation-build\Lacuna\Lacuna.exe collect --out .\.cache\r1-remediation-dry-run-must-not-exist --start 2026-11-23T00:00:00Z --end 2026-11-30T00:00:00Z --dry-run` | Passed; reported no files written and output path remained absent. |
| `powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\release\Lacuna\Verify-LacunaRelease.ps1 -ReleaseDirectory .\release\Lacuna` | Passed: canonical release's 42 files. |
| `Get-FileHash .\release\Lacuna-1.0.0-win-x64.zip -Algorithm SHA256` compared with `.sha256` sidecar | Matched: `64ee968eca2faedbfe5fc538ac6cd7421a13b181afcd563bf869a23aeb3c5e5b`. |
| `.\release\Lacuna\Lacuna.exe version` and `--help` | Passed; version `lacuna 1.0.0`, supported commands listed. |
| `git -c core.whitespace=cr-at-eol diff --check` | Passed before commits; CRLF-aware whitespace check. |

The full suite ran under the normal token and recorded three environment
skips; the exact skipped tests then passed in the elevated run. `uv build
--offline` ran before the last documentation-only report commit. The two clean
release builds were built from committed source and verified. The clean-source
build did not modify `release/`; staging and generated results are under
ignored `dist/` and `.cache/`.

## 7. Commits and changed files

- `8268c2058512d69dab67123d133f8a8a6562e8b3` — `docs: preserve R1 independent acceptance review` (original report and index).
- `de091f65576c85e7050cf34b0ea2313e0cf55777` — `feat(release): record clean-source build provenance` (`scripts/release/windows_release.py`, PowerShell build/verifier, packaging tests).
- `97ce298de9fbb9d756eb2e2ed863ccff67b42766` — `docs: propose release signing and verification policy` (handbook, roadmap, user doc index, policy proposal).
- `d5a558a6361ec2f7f313a805dc20485950113341` — `docs: record R1 remediation evidence` (this report and history index).

This report is a separate documentation change. The canonical release files
and historical manifest were not edited.

## 8. Outstanding deviations and maintainer decisions

1. Concurrent filesystem replacement during path verification/open is not
   covered by a race test. The three static symlink/reparse tests passed with
   an elevated token.
2. Exact source-to-binary provenance for the existing schema `/1` release
   cannot be reconstructed from available Git history or its manifest.
3. The new schema and two matching builds improve future provenance and
   repeatability but do not establish independent-machine reproducibility or
   prove a binary contains each recorded input.
4. Static path validation and later file opens are not atomic. Current parser
   content is hash-checked before use; a race causing an attempted outside
   read has not been ruled out with a targeted race test.
5. No live host collector validation, Sandbox test, Windows 10 test, or
   non-English UI test was performed.

Maintainer decisions required:

- Approve or reject the proposed signing policy and choose whether the
  existing unsigned release remains the reference or a future replacement is
  prepared.
- Make the formal R1 disposition. This report does not grant acceptance or
  change V05–V10 dispositions.

## 9. Recommendation

**R1 remediation recommendation: `ACCEPTANCE WITH DOCUMENTED SECURITY
DEVIATIONS`.** The three static symlink/reparse tests passed under an elevated
token. The remaining deviations are the untested concurrent filesystem race,
the unrecoverable provenance gap in the existing schema `/1` release, and the
unapproved signing policy. Formal R1 acceptance remains the maintainer's
decision. No new numbered milestone is started.
