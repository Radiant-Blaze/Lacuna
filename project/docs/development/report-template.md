# Agent report — A<n> <Slice name>

**Status:** DONE | DONE_WITH_DEVIATIONS | BLOCKED
**Agent / model:** <name>
**Branch / commit:** `agent/A<n>-<slug>` / `<sha>`
**Date (UTC):** <YYYY-MM-DD>
**Gate requested:** G<n>

---

## 1. Scope delivered

What exists now that did not before. Bullet points, concrete artifacts. No
marketing.

## 2. Files changed

Exact paths, grouped by ownership. New files marked `(new)`.

## 3. Contract changes

`none` unless approved in advance. If not none:

- Current signature/schema:
- Proposed change:
- Why the current contract is insufficient:
- Affected agents/files:
- Smallest migration:
- Supervisor approval reference:

## 4. Commands run

For each command: the verbatim command and the relevant output tail. Include
environment details only when they affect the result (OS, PowerShell version).
Do not paste the entire suite log; paste the summary and any failure.

```text
$ <command>
<output>
```

## 5. Tests added

| Test | File | What it proves | Would fail if... |
|---|---|---|---|
| | | | |

## 6. Evidence

Hashes, CLI output, generated file listings, schema validation output, timings.
This section is for artifacts the supervisor can independently check.

## 7. Decisions and deviations

Any choice the task file left open. Any deviation from the task file, with the
reason. If none: `none`.

## 8. Known issues and limitations

Bugs, gaps, flaky areas, unresolved security concerns. If none, say `none` and
explain why you are confident.

## 9. Self-assessment against acceptance

| Acceptance criterion | Pass/Fail | Proof |
|---|---|---|
| | | |

## 10. Handoff notes

What the next agent needs to know. Do not include praise or summaries of the
design.

---

## Honesty rules

- Every claim needs a command or an artifact.
- "Should work" is not evidence.
- Do not mark a gate `PASS`; only the supervisor does.
- If you did not run it, say so.
- If it is not implemented, say so. A blocked report is better than a false
  completion.
