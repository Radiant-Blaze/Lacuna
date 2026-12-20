# V06 live-test scope design

**Status:** Proposed only; not authorized or executed  
**Date:** 2026-12-01  
**Baseline:** `work/v1-evolution` / `17eeb8f574e46346401388314a0f627747c118fe`

## Purpose

Test only the V06 Task Scheduler Operational event source on an isolated
Windows environment, without collecting unrelated event records or host
metadata. The current collector cannot satisfy that scope: `--channels`
limits event export but does not disable channel-state enumeration, audit
policy, host/service/Defender metadata, registry policy reads, or Prefetch
listing. This design must not be executed against the current collector until
scope isolation is implemented and approved.

## Proposed execution contract

| Authorization field | Proposed bounded value |
|---|---|
| Environment | Owner-designated disposable Windows Sandbox or isolated Windows VM; record edition/build and PowerShell version, not host/user identifiers. |
| Event export channel | Exactly `Microsoft-Windows-TaskScheduler/Operational`. |
| Channel-state lookup | Task Scheduler only. Do not enumerate Security, System, Sysmon, PowerShell, Defender, or other channels. |
| Other sources | None: no audit policy, host snapshot, services, Defender status, policy registry values, or Prefetch listing. |
| Window | Owner supplies a fixed UTC interval no wider than 24 hours and ending before the test begins. |
| Event cap | 20 Task Scheduler records; verify the collector requests the one-record lookahead and writes no more than 20. |
| Output | Owner designates a fresh directory outside the repository and outside any evidence bundle. Refuse an existing path. |
| Privilege | Standard-user token by default. Any elevation requires separate explicit approval; do not bypass access controls. |
| Cleanup | No automatic cleanup. Preserve the output only in the designated disposable test directory until the owner reviews validation, then delete only that exact authorized directory if approved. |
| Data handling | Do not print event payloads, usernames, task names, paths, hostnames, or live evidence hashes in reports. Store only pass/fail, counts, environment, and failure reason. |

The exact output directory, UTC interval, privilege level, and cleanup
authorization are intentionally unspecified until the owner designates them.

## Proposed command shape

This illustrates the future interface only; `--sources` is **not currently
implemented** and the command must not be run as written:

```text
uv run lacuna collect --out $APPROVED_OUT `
  --start $APPROVED_START_UTC --end $APPROVED_END_UTC `
  --sources event-logs `
  --channels Microsoft-Windows-TaskScheduler/Operational `
  --max-events-per-channel 20
```

The proposed source selector must be fail-closed. It may not silently broaden
to the legacy all-source behavior. Existing behavior remains the default when
the new selector is omitted. Dry-run must disclose the exact event and
metadata collectors that would execute. Omitted `--channels` may select the
legacy default set; an explicitly empty `--channels ""` must be rejected, not
silently treated as omitted.

## Validation sequence after approval

1. Run synthetic/mocked tests proving selected-only calls, excluded collectors
   not called, channel error mapping, cap behavior, partial failure state, and
   manifest/source consistency. Do not mutate host settings to force errors.
2. Confirm dry-run names only the selected source and output path and creates
   no files.
3. Run the bounded collection once on the approved isolated environment.
4. Run the read-only V06 bundle validator on the output. Require exactly one
   Task Scheduler source or one explicit Task Scheduler missing-state record,
   no host data, no unrelated source paths, correct manifest-to-file inventory,
   matching source size/hash, valid XML, and count within the cap.
5. If repeatability is authorized, run twice with the same fixed interval and
   compare stable manifest fields and source hashes after excluding generated
   bundle IDs and collection timestamps. Do not claim byte-identical bundles.
6. Record only aggregate results and the approved environment details. Do not
   embed the bundle, source hash, or event text in reports.

The current validator is
`scripts/release/validate_v06_collector_bundle.py`. It intentionally rejects
the current collector's normal output because that output contains unrelated
sources and host metadata.

## Failure cases

- A disabled or missing Task Scheduler channel should produce a specific
  `channel_disabled` or `channel_not_found` state and no event source file.
- An actual access-denied outcome may be observed only if it naturally occurs
  under the approved token. Do not modify ACLs or elevate merely to create a
  failure. Synthetic tests should cover `access_denied`.
- Generic listing/export errors must be `collection_error`, not disguised as
  `channel_not_found`.
- No-match handling must not perform an unfiltered event query outside the
  approved window. Either use a bounded, approved readability check or report
  the ambiguity without probing outside the window.
- A partial bundle must not be success-shaped: failed source state, omitted
  source, and incomplete manifest must be distinguishable.

## Required approvals before implementation or live execution

1. Approve the general source-family selector and its default compatibility
   semantics, including approval for a new CLI option and any Python wrapper
   signature change.
2. Approve a manifest representation for requested/selected sources and
   intentional non-selection, or explicitly approve reuse of existing fields
   after confirming analyzer/report behavior. Frozen schema changes require
   owner approval.
3. Designate the isolated environment, exact allowed channel, output
   directory, privilege, time window, cap, and cleanup boundary.
4. Approve the test-only handling of generated live bundle artifacts. No real
   event data or private-data hashes may be committed or included in reports.

No implementation or live test is authorized by this design document.
