# 06 — CLI and Report UX

**Status:** frozen for v0.1. A3 implements this surface; A0 provides the
skeleton. The CLI is the only component that orchestrates I/O and exit codes.

---

## 1. Invocation

```text
lacuna [--debug] [--no-color] <command> [options]

Commands:
  verify    Verify a bundle's manifest, paths, sizes, and hashes
  sources   Run analysis and print the source-trust inventory
  analyze   Analyze a bundle and write JSON/Markdown/HTML reports
  explain   Explain one finding from an existing report
  catalog   Print the expectation and finding catalogs
  collect   Collect a read-only bundle on Windows
  version   Print the version

Global options:
  --debug       Print a traceback on internal errors (exit 4 only)
  --no-color    Disable ANSI color (also honors NO_COLOR)
  --version     Print version and exit
  -h, --help    Show help
```

- `--debug` and `--no-color` must appear before the subcommand.
- `lacuna --version` and `lacuna version` print `lacuna 0.1.0` (or the current
  version).
- Help text includes the examples from this document.
- Unknown commands/options → usage error, exit `2`.
- Errors go to stderr; machine-readable output goes to stdout; report files go
  to disk.
- No progress bars or spinners. The output must be reproducible.

---

## 2. `verify`

```text
lacuna verify BUNDLE [--json]
```

Checks:

1. `manifest.json` exists, parses, and matches schema `lacuna.bundle/1`.
2. Source IDs, kinds, paths, size limits, and path containment are valid.
3. Every listed file exists, is a regular file, has the declared size, and
   matches SHA-256.
4. No symlink/reparse escape, no case-insensitive path collision.

Does not parse event content. Does not run analysis.

Exit codes: `0` clean, `3` any issue, `2` usage.

### Text output — clean

```text
Bundle: case-042
Schema: lacuna.bundle/1
Host:   WS-01
Window: 2026-11-23T00:00:00Z .. 2026-11-30T00:00:00Z (explicit)
Manifest SHA-256: 9f2c1d...e7
Sources: 8 (8 verified)
Result: OK
```

### Text output — failure

```text
Bundle: case-042
Sources: 8 (7 verified, 1 failed)
FAIL  evtx-security  hash mismatch
      expected  3f7a...
      actual    9b21...
Result: FAILED
Hint: if this is a lab copy, analysis can continue with --allow-unverified;
      the affected source will be reported as untrusted (LAC-EV-014).
```

Exit `3`.

### JSON output

```json
{
  "schema": "lacuna.verify/1",
  "bundle_id": "01JQ8Z...",
  "manifest_sha256": "9f2c...",
  "verified": false,
  "issues": [
    {
      "source_id": "evtx-security",
      "code": "hash_mismatch",
      "message": "SHA-256 does not match the manifest",
      "expected": "3f7a...",
      "actual": "9b21..."
    }
  ]
}
```

JSON mode still exits `3` on failure. No report files are written.

---

## 3. `sources`

```text
lacuna sources BUNDLE [--json] [--allow-unverified] [--now ISO8601]
                       [--catalog PATH] [--max-events N] [--max-source-mb N]
```

Runs the full analysis pipeline (verify, ingest, analyze) and prints only the
source inventory. It exists so an analyst can inspect trust state without
opening the report. It is not a faster path; it uses the same engine.

Exit codes: `0` success, `3` bundle invalid/unverified without the flag, `4`
internal error. Findings do not change the exit code.

### Text output

```text
Bundle: case-042 (verified)
Host:   WS-01
Window: 2026-11-23T00:00:00Z .. 2026-11-30T00:00:00Z

SOURCE                 KIND             CHANNEL                                  STATE        EVENTS  FIRST                 LAST                  ERRORS
evtx-security          evtx_xml         Security                                 suppressed     1200  2026-11-23T00:00:01Z  2026-11-29T02:11:07Z       0
evtx-system            evtx_xml         System                                   trusted        8421  2026-11-23T00:00:02Z  2026-11-29T23:59:58Z       0
evtx-sysmon            evtx_xml         Microsoft-Windows-Sysmon/Operational     trusted       90211  2026-11-23T00:00:03Z  2026-11-29T23:59:59Z       0
...
```

Reasons for a non-trusted state are printed after the table:

```text
evtx-security: suppressed (clear_event:1102)
evtx-powershell: degraded (powershell_gap)
```

### JSON output

Schema `lacuna.sources/1`:

```json
{
  "schema": "lacuna.sources/1",
  "bundle_id": "01JQ8Z...",
  "manifest_sha256": "9f2c...",
  "sources": [
    {
      "source_id": "evtx-security",
      "kind": "evtx_xml",
      "channel": "Security",
      "state": "suppressed",
      "reasons": ["clear_event:1102"],
      "events": 1200,
      "first_utc": "2026-11-23T00:00:01Z",
      "last_utc": "2026-11-29T02:11:07Z",
      "parse_errors": 0
    }
  ]
}
```

---

## 4. `analyze`

```text
lacuna analyze BUNDLE -o DIR
                  [--format json,md,html]
                  [--now ISO8601]
                  [--fail-on none|low|medium|high|critical]
                  [--allow-unverified]
                  [--catalog PATH]
                  [--max-events N]
                  [--max-source-mb N]
```

- `BUNDLE` is a directory containing `manifest.json`.
- `-o/--out` is required. It is created if missing.
- `--format` is a comma-separated subset of `json,md,html`, default
  `json,md,html`. Duplicates are ignored; order is preserved for the "Wrote"
  line. Empty/invalid → exit `2`.
- `--now` sets `generated_utc` and is the only wall-clock input. It must be an
  ISO 8601 timestamp with a timezone; naive timestamps → exit `2`. Default:
  current UTC.
- `--fail-on` defaults to `none`. If set, exit `10` when any finding severity is
  at or above the threshold. `none` never triggers exit 10.
- `--allow-unverified` continues after hash/size failures, emits `LAC-EV-014`,
  and marks affected sources `unavailable`.
- `--catalog` overrides the built-in expectation catalog. A malformed catalog is
  a tool/config error, exit `4`.
- `--max-events` overrides the total event cap; `--max-source-mb` overrides the
  per-source size cap. Values must be positive integers.
- The output directory must not be inside the bundle. Refuse with exit `2`.
- Existing report files are overwritten atomically; other files are untouched.

### Text output

```text
Lacuna 0.1.0 — evidence trust assessment
Bundle: case-042 (id 01JQ8Z..., verified)
Host:   WS-01
Window: 2026-11-23T00:00:00Z .. 2026-11-30T00:00:00Z (explicit)
Sources: 8 | trusted 4 | degraded 2 | suppressed 1 | unavailable 1
Findings: 5 | critical 1 | high 2 | medium 2 | low 0 | info 0

Top judgments:
  1. [critical] Security event log was cleared at 2026-11-29T02:11:07Z ...
  2. [high] Process Creation auditing is enabled and 42 Sysmon events ...
  3. [medium] No Security events were recorded between 2026-11-28 ...

Blind capabilities: process_execution, powershell_execution
Wrote: out/report.json, out/report.md, out/report.html
```

No findings:

```text
Findings: 0
No trust findings were produced.
This report does not establish that the host is clean.
Wrote: out/report.json, out/report.md, out/report.html
```

`--fail-on` triggered:

```text
... summary ...
FAIL: 1 finding at or above 'high' (--fail-on high)
Wrote: out/report.json, out/report.md, out/report.html
```

Exit `10`.

### Human report

`report.md` and `report.html` follow `docs/05-findings.md` §7. The HTML file is
self-contained: no scripts, no external CSS/fonts/images; documentation links
only. CSP meta is mandatory. Every dynamic value is escaped.

### Reproduction

The report's "Reproduction" section prints:

```bash
lacuna analyze <bundle-name> -o <out-dir> --now 2026-11-30T12:00:00Z
```

Use relative names, not absolute local paths.

---

## 5. `explain`

```text
lacuna explain REPORT.json INSTANCE_ID [--json]
```

Reads an existing `report.json`; does not need the bundle. Prints one finding in
full. `INSTANCE_ID` is the exact `LAC-EV-XXX:hash` string from the report.
Unknown ID or invalid report → exit `2` with a clear message. This command is
read-only.

### Text output

```text
LAC-EV-001:9c1f4a2b7d10 — Security event log was cleared
Severity: critical | Confidence: high | Category: integrity
Affected sources: evtx-security
Trust effect: suppressed (log_integrity, process_execution, logon_activity)

Summary
  The Security event log was cleared at 2026-11-29T02:11:07Z ...
Why it matters
  A cleared log cannot support conclusions about the period it covered. ...
Evidence
  [event] 2026-11-29T02:11:07Z  evtx-security  2f9c1d0e8a7b6c5d
          Security 1102 (log cleared)
          SubjectUserName=analyst; SubjectDomainName=WS-01
Facts
  channel: Security
  previous_event_utc: 2026-11-29T02:10:58Z
Alternatives
  - Authorized log maintenance or retention action.
  - ...
Recommendations
  - Collect the same window from WEF, SIEM, or EDR ...
ATT&CK
  T1070.001
References
  https://learn.microsoft.com/...
```

### JSON output

Prints the finding object from the report (same shape as `docs/05-findings.md`
§3), with no wrapper. Exit `0`.

---

## 6. `catalog`

```text
lacuna catalog [--json] [--catalog PATH]
```

Prints the expectation catalog and the finding types with their versions. No
bundle is needed. A custom `--catalog` is validated; malformed → exit `4`.

### Text output

```text
Catalog: lacuna.expectations/1 (version 1, sha256 4a1f...)
Expectations (10)
  EXP-PROC-4688       event_presence   -> LAC-EV-007   Process creation auditing yields 4688
  EXP-PS-4104-WINPS   event_presence   -> LAC-EV-008   Windows PowerShell script block logging yields 4104
  ...
Finding types (14)
  LAC-EV-001  critical  integrity      Security or system event log was cleared
  ...
```

### JSON output

Schema `lacuna.catalog/1`:

```json
{
  "schema": "lacuna.catalog/1",
  "catalog_version": "1",
  "catalog_sha256": "4a1f...",
  "expectations": [
    {
      "id": "EXP-PROC-4688",
      "kind": "event_presence",
      "title": "...",
      "finding": "LAC-EV-007"
    }
  ],
  "findings": [
    {
      "id": "LAC-EV-001",
      "title": "Security or system event log was cleared",
      "category": "integrity",
      "default_severity": "critical",
      "default_confidence": "high"
    }
  ]
}
```

---

## 7. `collect`

```text
lacuna collect --out DIR --start ISO8601 --end ISO8601
               [--channels LIST]
               [--max-events-per-channel N]
               [--dry-run]
```

Windows only. Wraps `collector/LacunaCollect.ps1` with a fixed, read-only
argument list. `--channels` is a comma-separated list of channel names; the
default is:

```text
Security,System,Microsoft-Windows-Sysmon/Operational,Microsoft-Windows-PowerShell/Operational,PowerShellCore/Operational,Microsoft-Windows-Windows Defender/Operational
```

- `--start`/`--end` must be ISO 8601 with timezone, `start < end`.
- `--out` must not exist with a non-empty manifest; the collector refuses to
  overwrite an existing bundle. It may create the directory.
- `--max-events-per-channel` default 200000, positive integer.
- `--dry-run` prints the plan and creates no files.
- The CLI passes arguments as an array to PowerShell; never concatenates bundle
  or user strings into a command line.
- On non-Windows, exit `2` with "collect is supported on Windows only".
- The collector never clears logs, changes services/registry, or executes bundle
  content.

### Dry-run output

```text
Collector plan (dry run)
  Output:   C:\cases\host-01
  Window:   2026-11-23T00:00:00Z .. 2026-11-30T00:00:00Z
  Channels: Security, System, Microsoft-Windows-Sysmon/Operational, ...
  Would write: manifest.json, sources/evtx-security.xml, sources/evtx-system.xml, ...
  Would record missing channels in collection.missing.
  No files were written.
```

### Collection output

```text
Collecting host WS-01 ...
  Security: 18422 events -> sources/evtx-security.xml
  System: 8421 events -> sources/evtx-system.xml
  Microsoft-Windows-Sysmon/Operational: 90211 events -> sources/evtx-sysmon.xml
  PowerShellCore/Operational: channel not found (recorded as missing)
  ...
  manifest.json (sha256 9f2c...)
Bundle written: C:\cases\host-01
Next: lacuna verify C:\cases\host-01
```

Partial collection exits `0` if a valid manifest was written, with warnings.
Total failure (no manifest) exits `4`.

---

## 8. Exit codes

| Code | Meaning | Commands |
|---|---|---|
| `0` | Success, no threshold triggered | all |
| `2` | Usage/input error | all |
| `3` | Invalid/unverified bundle | `verify`, `sources`, `analyze` |
| `4` | Internal analysis, catalog, collector, or report error | `verify`, `sources`, `analyze`, `catalog`, `collect` |
| `10` | Findings at/above `--fail-on` | `analyze` only |

`explain` uses `2` for an invalid report or unknown instance ID.

---

## 9. Global behavior

### Color

- ANSI color only when stdout is a TTY, `NO_COLOR` is unset, and `--no-color`
  is absent.
- Color is never the only state indicator; labels (`critical`, `trusted`) are
  always printed.
- Strip ANSI/control characters from all bundle-derived strings before printing.

### Errors

- Usage errors: `error: <message>` plus `Try 'lacuna <command> --help'.`
- Bundle errors: one line plus a table of issues (max 20; more are summarized).
- Internal errors: `error: analysis failed: <message>`; `--debug` adds a
  traceback. Never print a traceback for expected bundle/parse failures.
- Do not print the analyst's absolute bundle/output paths in reports; console
  may print the path the user gave. Host-internal evidence paths may appear in
  evidence and must be escaped.

### JSON

- JSON output is UTF-8, `ensure_ascii=False`, sorted keys, indent 2, trailing
  newline.
- Timestamps use `YYYY-MM-DDTHH:MM:SSZ` in reports and JSON console output.
- No NaN/Infinity. No analyst/bundle absolute paths in report JSON;
  host-internal evidence paths are allowed and escaped.

### Files

- Create the output directory with `mkdir(parents=True, exist_ok=True)`.
- Write each report to `name.tmp.<pid>` and `os.replace` to the final name.
- Refuse `out_dir` inside `bundle_root` (exit `2`).
- Do not follow symlinks when writing; if the target exists and is not a regular
  file, refuse.
- Do not delete unrelated files.

### Determinism

- With the same bundle, catalog, options, and `--now`, the bytes of all three
  reports are identical.
- The `Wrote:` line lists formats in the requested order.
- No locale-dependent sorting or number formatting.

---

## 10. Help text requirements

`lacuna --help` lists the commands with one-line descriptions. Each subcommand
help includes:

- the synopsis,
- what it reads/writes,
- exit codes,
- one example,
- a pointer to `docs/06-cli-ux.md` for details.

Example for `analyze`:

```text
usage: lacuna analyze [-h] -o DIR [--format FORMATS] [--now ISO8601]
                      [--fail-on LEVEL] [--allow-unverified] [--catalog PATH]
                      [--max-events N] [--max-source-mb N] BUNDLE

Analyze a bundle and write report.json, report.md, report.html.
Exit 0 on success; 3 if the bundle is invalid/unverified; 4 on internal error;
10 if --fail-on is triggered.

Example:
  lacuna analyze case-042 -o out --now 2026-11-30T12:00:00Z --fail-on high
```

---

## 11. UX acceptance tests

A3 must test:

1. `verify` clean/fail/hash-mismatch, text and JSON.
2. `analyze` all formats, default and explicit; output inside bundle refused.
3. `--format` invalid/duplicate/empty.
4. `--now` naive/invalid; determinism of bytes across two runs.
5. `--fail-on` boundaries (`none`, `high` with a high finding, `critical` with a
   medium finding).
6. `--allow-unverified` emits `LAC-EV-014` and continues; without it exits 3.
7. `sources` text/JSON and reasons.
8. `explain` known/unknown ID, invalid report.
9. `catalog` text/JSON and custom catalog error.
10. `collect` non-Windows error and dry-run (Windows smoke).
11. HTML has no `<script>`, no external asset references, CSP meta, and escapes
    a `<script>` string in evidence.
12. Console output contains no ANSI when `NO_COLOR=1`/`--no-color`.
13. Exit codes match §8 for every path.
