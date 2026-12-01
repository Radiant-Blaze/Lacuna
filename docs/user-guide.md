# Lacuna user guide

Lacuna is for incident responders, DFIR analysts, and reviewers who need to assess evidence reliability before relying on a timeline. It answers three questions:

1. Which sources were collected, intact, and parsed?
2. Which sources cover the investigation window, and when were they blind or suppressed?
3. Given observed activity and configuration, what evidence should exist, and what supports that assessment?

It assesses evidence quality. It does not make a compromise verdict or replace a timeline explorer.

## Install and prerequisites

Use Python 3.11+ and `uv` for repository development:

```powershell
uv sync --dev
uv run lacuna --help
```

The analyzer works offline on Windows and Linux. Collection uses Windows PowerShell 5.1 and is supported on Windows only. Some channels require elevation. Use only systems you own or are authorized to examine.

## Collecting a bundle on Windows

First preview the collection plan:

```powershell
uv run lacuna collect --out WS-01-case --start 2026-11-29T00:00:00Z --end 2026-11-30T00:00:00Z --channels Security,System --dry-run
```

Then collect the selected channels:

```powershell
uv run lacuna collect --out WS-01-case --start 2026-11-29T00:00:00Z --end 2026-11-30T00:00:00Z --channels Security,System
```

The output directory must not already contain `manifest.json`. The collector records files it could not obtain in the bundle manifest rather than silently treating them as collected. Run elevated when permitted and required for the selected sources; partial collection is still explicit in the bundle.

The v0.1 collector exports EVTX XML, audit policy, channel state, host snapshot, and Prefetch metadata where available. It does not acquire memory, credentials, binary registry hives, or binary EVTX files, and it does not modify services, logs, or registry settings.

## Verify and analyze

Verify first:

```powershell
uv run lacuna verify WS-01-case
```

Analyze using an explicit UTC `--now` to make report bytes reproducible:

```powershell
uv run lacuna analyze WS-01-case -o out --format json,md,html --now 2026-11-30T12:00:00Z
```

The output directory must be outside the bundle. Formats are `json`, `md`, and `html`. Use `--fail-on low|medium|high|critical` to return a finding-sensitive exit code; default behavior does not fail on findings. Use `--allow-unverified` only when deliberately analyzing a lab copy after an integrity mismatch; the report records the unverified state and `LAC-EV-014`.

Use `lacuna explain` with a report finding instance ID to inspect one finding:

```powershell
uv run lacuna explain out/report.json LAC-EV-001:1c3e85b591ca
```

`lacuna catalog --json` prints the implemented finding and expectation catalogs. `lacuna sources` prints the source inventory and trust states.

### Exit codes

| Code | Meaning |
|---:|---|
| 0 | Command completed; analysis did not meet the selected `--fail-on` threshold. |
| 2 | Usage or invalid option. |
| 3 | Invalid bundle, manifest, path, or integrity failure. |
| 4 | Analysis, catalog, or report failure. |
| 10 | Analysis completed and met the selected finding threshold. |

## Reading reports

- **Summary** gives source and finding counts and the strongest judgments.
- **Findings** state what evidence shows, what it does not show, benign alternatives, and next steps. Each finding cites event, artifact, fact, or integrity evidence.
- **Source inventory** lists kind, parse counts, coverage, trust state, and reasons.
- **Expectations** explain whether expected evidence was satisfied, unsatisfied, indeterminate, or not applicable.
- **Coverage** summarizes capabilities as observed, partial, blind, or not collected.
- **Method** records the analysis window, catalog, and configured limits.

HTML is self-contained, has a restrictive Content Security Policy, and contains no JavaScript or externally loaded assets. Treat every format as sensitive case material.

## Interpreting states and findings

`trusted` means the source was collected, parsed, covers the assessed window, and has no integrity finding. It does not mean complete or truthful. `degraded` means some part of the source is less usable. `suppressed` means evidence indicates clearing or stopping. `unavailable` means the source is absent, cannot be parsed, or cannot be verified.

`indeterminate` means preconditions or evidence are insufficient to decide whether an expectation holds. It is not a clean result. Severity describes potential impact on evidence trust; confidence describes support for the finding from available evidence. Read both with the evidence and alternatives.

## Common workflows

### Security log clear

An event such as Security 1102 supports a finding that the Security log was cleared. The report identifies the affected source and explains that prior Security evidence may be unavailable. It does not identify who cleared it or establish intent.

### Missing 4688

Absence of 4688 alone is not enough. Lacuna evaluates audit policy and observed execution evidence before evaluating the expectation. If prerequisites are unknown, the result remains indeterminate.

### Sysmon stopped

Sysmon service or configuration evidence can suppress that source for a period. A suppression finding applies to the affected source; it does not invalidate every source on the host.

### Audit policy changed

An audit-policy change is interpreted alongside current policy and activity evidence. The report describes the policy transition and its telemetry implications, not an actor or motive.

### Missing source

Collection failures are recorded as unavailable sources and may produce collection findings. Collect an independent source or rerun the authorized collection with the required access; do not convert absence into evidence of inactivity.

## Troubleshooting

- **PowerShell execution policy:** the wrapper uses `-ExecutionPolicy Bypass` for its bundled script. Follow your organization's policy and execution controls.
- **Access denied:** rerun only when authorized and with the access required for that source; the collector records partial failures.
- **Channel not found:** confirm the channel exists on that Windows version; unsupported or unavailable channels remain missing.
- **Large logs:** collection is bounded by the requested time window and `--max-events-per-channel`; increase limits only when the collection plan and disk capacity permit.
- **Locale or encoding issue:** supported exports use explicit decoding and parse warnings. Preserve original files and inspect warnings rather than editing evidence in place.
- **Hash mismatch:** stop and preserve the bundle. Do not silently modify the manifest. If analyzing a deliberate lab copy, `--allow-unverified` reports the integrity issue explicitly.

## Privacy, limitations, and non-goals

Reports may contain hostnames, usernames, SIDs, paths, and short evidence excerpts. Store and share them through approved case channels. v0.1 has no automatic redaction, manifest signing, binary EVTX/registry parsing, GUI, live response, or claim-level verification. Hash verification proves consistency with the manifest, not authenticity. Lacuna makes no admissibility claim. See [the limitations and risks](11-risks.md) and [security model](08-security.md).
