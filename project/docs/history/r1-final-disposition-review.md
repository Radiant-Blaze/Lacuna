# Lacuna R1 final disposition review

**Review date:** 2026-12-20  
**Reviewed branch:** `main`  
**Reviewed HEAD:** `63b3124e86b5f2db38e05c962f0d8c4bff3e7df3`  
**Recommendation:** `ACCEPTANCE WITH DOCUMENTED SECURITY DEVIATIONS`  
**Formal acceptance:** Not granted; maintainer decision required

This review assesses the committed R1 evidence and makes a recommendation. It
does not change milestone status or constitute maintainer acceptance.

## 1. Executive verdict

The evidence supports recommending **ACCEPTANCE WITH DOCUMENTED SECURITY
DEVIATIONS**. The three previously skipped symlink/reparse tests passed under
an Administrator token. The remaining limitations are bounded and stated:
the concurrent filesystem replacement race has not been tested; the exact
dirty source tree behind the historical release cannot be reconstructed; and
the release signing policy is still a proposal awaiting maintainer approval.

No evidence in this review establishes a successful exploit of the concurrent
race, reconstructs or verifies the historical release against its exact
original source, or grants approval to sign. Formal R1 disposition remains a
maintainer decision.

## 2. Exact repository baseline

- Branch: `main`
- HEAD: `63b3124e86b5f2db38e05c962f0d8c4bff3e7df3`
- Latest commit: `docs: update R1 security validation evidence`
- `git status --short --untracked-files=all`: empty before this report was created
- Index: clean
- No non-ignored untracked files were reported.
- The latest commit changes only `project/docs/history/r1-remediation-report.md`
  and `project/docs/roadmap.md`; it records the elevated test pass and updated
  R1 evidence.

Recent relevant history, in order:

- `8268c2058512d69dab67123d133f8a8a6562e8b3` — preserve R1 independent review.
- `de091f65576c85e7050cf34b0ea2313e0cf55777` — schema v2 provenance and
  clean-source build guard.
- `97ce298de9fbb9d756eb2e2ed863ccff67b42766` — signing-policy proposal and
  handbook/roadmap links.
- `d5a558a6361ec2f7f313a805dc20485950113341` — R1 remediation evidence.
- `63b3124e86b5f2db38e05c962f0d8c4bff3e7df3` — elevated security-test evidence.

The ignored `.cache/r1-elevated-symlink-tests.log` and its runner script are
present as local validation evidence. They do not appear in Git status and
were not changed during this review.

## 3. Original R1 findings

The [original review](./r1-acceptance-review.md) recorded:

1. The canonical release manifest referred to source revision `17eeb8f574e4`
   with `source_tree_dirty: true`, but did not inventory the dirty changes.
2. Three symlink/reparse tests skipped because the original standard-user
   process could not create symlinks.
3. A clean build differed in size and ZIP hash from the canonical release.
4. A possible filesystem check/use race needed careful distinction from the
   separate parser content-integrity check.
5. The Windows distribution was unsigned; checksums alone did not identify a
   publisher.

The original report is a historical record for its exact baseline. Its three
skips are superseded by the later elevated test result below, not erased from
the original observation.

## 4. Elevated security-test evidence

The transcript at `.cache/r1-elevated-symlink-tests.log` records Windows
PowerShell 5.1.26100.10248 on Windows NT build `10.0.26300.0`. Before pytest,
the runner script checked that the process identity belonged to the Windows
Administrator role and would exit 5 if that check failed. The transcript
records `Elevated identity`, then the passing result and `PYTEST_EXIT_CODE=0`.
The test run is therefore evidenced as having an Administrator token; the
three successful link creations also demonstrate that this token could create
the test symlinks.

The exact command in the runner script was:

```powershell
.\.venv\Scripts\python.exe -m pytest -q -rs `
  project/tests/packaging/test_windows_release.py::test_release_manifest_rejects_reparse_points `
  project/tests/security/test_paths.py::test_symlinked_source_is_rejected_without_reading_outside_bundle `
  project/tests/unit/model/test_paths.py::test_safe_join_rejects_symlink_outside_root
```

Observed result: **3 passed in 0.68 seconds**, exit code 0. This covers the
three earlier environmental skips:

| Test | Security property exercised | Evidence |
|---|---|---|
| `test_release_manifest_rejects_reparse_points` | Creates a symlink to a synthetic outside file in a release tree and expects `verify_release` to reject it as a symlink or reparse point. | Test passed under Administrator token. |
| `test_symlinked_source_is_rejected_without_reading_outside_bundle` | Creates an outside synthetic canary and a bundle source symlink; expects `safe_join` to reject the path before parser access. | Test passed under Administrator token. |
| `test_safe_join_rejects_symlink_outside_root` | Creates an outside synthetic canary and a symlink under the bundle root; expects `safe_join` to reject it and checks the canary text remains unchanged. | Test passed under Administrator token. |

The historical full-suite result remains **250 passed, 3 skipped** under the
normal token. The entire suite was **not** rerun under elevation. Its three
environmental skips are covered by this later targeted elevated run; they
should not be rewritten as a zero-skip full-suite result.

## 5. Assessment of remaining deviations

### A. Concurrent filesystem replacement — verified with limitations

`safe_join` checks each path component with `is_symlink` and `lstat`-based
reparse detection, resolves the candidate, and checks containment. The ingest
orchestrator later passes the returned `Path` to parser code. Parsers call
`read_source_bytes`, which performs a separate `stat`, opens the path by name,
reads a bounded buffer, and checks the bytes' length and SHA-256 against the
verified source metadata before returning the buffer to the parser.

The validation and open operations are therefore **not atomic**. Another
process able to modify the bundle could replace a checked path before the
later `stat` or open. An outside file could be read into the bounded buffer
before the content hash check rejects changed bytes. The current code does
not establish that no outside read is possible under concurrent mutation.
No concurrent exploit or outside-read race was demonstrated in the reviewed
evidence; this remains a theoretical/unverified race, not a proven
vulnerability.

Existing regressions cover same-size content replacement for each supported
source kind, a size change, source removal, and CLI failure without writing
reports after replacement. These prove fail-closed content integrity for the
tested mutations, not atomic path resolution or race resistance. Output
validation and later writes also use separate filesystem operations.

### B. Historical release provenance — verified with limitation

The committed `release/Lacuna/release-manifest.json` is schema
`lacuna.release/1`, records short source revision `17eeb8f574e4`, and sets
`source_tree_dirty` to `true`. It records environment fields, a lockfile hash,
and hashes/sizes for release files. It has no dirty-file list, no hashes for
the dirty source files, no build command, no dependency inventory, and no
build timestamp. The remediation report and original R1 evidence show that
the embedded collector differs from the collector at the recorded commit and
that the application entry point moved after that revision.

The exact dirty source tree cannot be reconstructed from the recorded
manifest and available history. The historical release has **not** been
verified against its exact original source, and the v2 tooling does not
retroactively repair that evidence.

For future builds, schema v2 records full commit identity, source dirty state
and changed-file inventory, build environment and command, dependencies,
build-input hashes, and artifact hashes. The official build script rejects a
dirty worktree before producing output. Two new builds from one clean commit
were byte-identical on this Windows 11 toolchain. That is evidence for repeat
builds in this environment, not proof of cross-machine reproducibility or a
source-to-binary attestation. This deviation is **not recoverable for the
existing release** from the evidence available.

### C. Release signing policy — maintainer decision required

`project/docs/user/release-security.md` marks itself a proposal awaiting
maintainer approval. The current distribution remains unsigned. No certificate,
identity, private key, signing service, or signature was created. Authenticode
signing and checksum verification are distinct from source provenance and
reproducibility. Signing-policy approval is a separate maintainer decision;
it is not evidence of R1 technical acceptance.

## 6. Cross-document consistency

**No contradiction was found about formal acceptance:** the roadmap keeps R1
formal disposition open, and both R1 reports frame acceptance as a
recommendation only. The handbook continues to describe the release as
unsigned and limits platform claims. The security policy clearly remains a
proposal.

Two wording issues should be kept in mind; this review does not change the
existing documents:

1. The roadmap's “Repository refactor” row says “Current tree: 247 passed/3
   symlink skips,” while the later R1 row records the newer full run of 250
   passed/3 skips plus the elevated targeted pass. The earlier row's use of
   “Current tree” is stale or ambiguous for the latest commit.
2. The handbook and release-security proposal say byte-for-byte executable
   reproducibility is not established or not claimed. The remediation report
   records two matching builds on one runner. These statements are compatible
   if the broader claim means cross-environment reproducibility, which remains
   unestablished, but the existing wording does not spell out that scope.

The original R1 report's three skips are correctly historical and do not
contradict the later elevated test result. No formal milestone disposition
was changed.

## 7. Evidence classification

| Area | Classification | Finding |
|---|---|---|
| Repository baseline | **VERIFIED** | Exact requested commit on `main`; clean tracked/index status; latest documentation commit present. |
| Three symlink/reparse test nodes | **VERIFIED** | Administrator-role check passed; all three nodes passed in 0.68 seconds. |
| Full suite under elevation | **NOT VERIFIED** | It was not run under elevation. Normal-token result remains 250 passed/3 environmental skips. |
| Static path traversal/reparse checks | **VERIFIED WITH LIMITATIONS** | Direct symlink tests passed; this does not prove resistance to concurrent replacement. |
| Concurrent replacement safety | **NOT VERIFIED** | Validation and file opening are separate; an outside read may occur before hash rejection under a race. No exploit was demonstrated. |
| Historical release source provenance | **VERIFIED WITH LIMITATION** | Manifest's dirty flag and old revision are confirmed; exact dirty source snapshot is unavailable and cannot be reconstructed from current evidence. |
| Future release provenance controls | **VERIFIED WITH LIMITATIONS** | V2 schema and clean-source guard exist; metadata is not a signature or independent build attestation. Same-runner repeated output matched. |
| Signing policy | **MAINTAINER DECISION REQUIRED** | Proposal only; no signature or signing identity exists. |
| Formal R1 disposition | **MAINTAINER DECISION REQUIRED** | No formal acceptance is recorded. |

## 8. Recommended formal disposition

**Recommend `ACCEPTANCE WITH DOCUMENTED SECURITY DEVIATIONS`.** The three
static symlink/reparse tests now pass under an Administrator token. The
recommendation must explicitly retain these deviations: the concurrent path
replacement race is unverified; exact source provenance for the old canonical
release is unrecoverable; and the signing policy remains unapproved. Do not
represent this recommendation as formal acceptance.

## 9. Outstanding maintainer decisions

1. Decide whether to record formal R1 acceptance with the race and historical
   provenance limitations documented.
2. Approve or reject the proposed signing policy.
3. Decide whether the existing unsigned release remains the reference or a
   future replacement should be prepared.

No V10 work is started by this review.
