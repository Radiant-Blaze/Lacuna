# 08 — Security Threat Model and Hardening

**Status:** frozen for v0.1. Applies to the analyzer, the collector, the bundle
format, and the reports.

This document is about the security of **Lacuna itself**. It is not a claim that
Lacuna makes a host secure.

---

## 1. Assets

| Asset | Why it matters |
|---|---|
| Evidence integrity | A report is only useful if it describes the bytes the analyst intended to analyze. |
| Analyst workstation | The analyzer runs on a trusted machine but parses hostile input. |
| Collector host | The collector runs elevated and must not modify the host or leak data. |
| Report content | Reports contain hostnames, usernames, paths, SIDs, and event excerpts. They are sensitive. |
| Tool supply chain | A compromised dependency or template could forge findings. |
| Audit trail | Hashes, manifest hash, catalog hash, and deterministic output let another analyst reproduce the assessment. |

Non-assets for v0.1: multi-tenant isolation, network service availability,
real-time detection, legal admissibility.

---

## 2. Trust boundaries

```mermaid
flowchart LR
    A[Authorized analyst] -->|runs| C[Collector on host]
    C -->|writes| B[Untrusted bundle]
    B -->|parsed by| L[Analyzer on analyst workstation]
    L -->|writes| R[Reports]
    H[Hostile bundle author] -.->|crafts| B
    S[Supply chain] -.->|deps/templates| L
```

1. **Bundle → analyzer**: fully untrusted. May be malicious, malformed,
   inconsistent, oversized, or crafted to exploit parsers.
2. **Collector → host**: privileged and read-only. A bug can modify the host or
   write outside the output directory.
3. **Analyzer → report**: report content is attacker-influenced (event fields,
   hostnames, usernames). It must be escaped and sanitized.
4. **Host → collector**: a compromised host can lie consistently. Hash
   verification proves integrity since collection, not truthfulness.
5. **Dependency → tool**: a malicious dependency can do anything. Minimize,
   pin, and review.

---

## 3. Threat model

| # | Threat | Vector | Impact | Likelihood | Mitigation | Test |
|---|---|---|---|---|---|---|
| T1 | XML external entity / file read | `evtx_xml` DOCTYPE/entity | Local file disclosure, SSRF-like behavior | Medium | `defusedxml` only; reject DTD/entities; no network; size/depth limits | XXE, entity expansion, external file canary |
| T2 | XML entity expansion / DoS | Billion laughs, deep nesting | Hang/OOM | Medium | Entity rejection, depth 128, event/size caps | Bomb fixtures, timeout |
| T3 | Path traversal | Manifest `../`, absolute, symlink | Read/write outside bundle | High | `safe_join`, lexical + resolved containment, symlink/reparse rejection, casefold collision | Traversal suite |
| T4 | Hash mismatch accepted silently | Tampered source | False trust | Medium | Fail closed; `--allow-unverified` explicit + `LAC-EV-014` | Tamper tests |
| T5 | Parser crash on malformed input | Bad CSV/JSON/REG/XML | Denial of analysis | High | Per-source exception boundary; warnings + `LAC-EV-013`; limits | Malformed corpus |
| T6 | Resource exhaustion | Huge manifest/source/field/line | OOM/CPU | Medium | Size/event/field/line limits; streaming XML; caps | Limit tests |
| T7 | HTML injection | Hostname/user/field contains `<script>` | Code execution when report opened | Medium | Jinja2 autoescape; CSP; no JS; escape every dynamic value; sanitize controls | Injection suite |
| T8 | ANSI/terminal injection | Field contains escape sequences | Terminal manipulation, spoofed output | Low/Medium | Strip control/ANSI; truncate; labels | Console tests |
| T9 | Report path escape/overwrite | `-o` inside bundle, symlink target | Evidence modification | Medium | Refuse output inside bundle; safe writes; `os.replace`; no symlink follow | CLI tests |
| T10 | Collector modifies host | Bug/malicious flag | Evidence destruction, system change | Low (but severe) | Read-only script; no clear/service/registry writes; fixed commands; review | Static + code review |
| T11 | Collector writes outside output | Path traversal/relative paths | Overwrite files | Low | Resolve output; create only under it; refuse existing manifest; `-LiteralPath` | Smoke/containment tests |
| T12 | Collector command injection | Channel name/user args | Arbitrary PowerShell | Medium | Pass as array/validated parameters; no `Invoke-Expression`; fixed command shapes | Review + fuzz args |
| T13 | Report leaks PII/secrets | Evidence excerpts, usernames, paths | Privacy breach | Medium | Minimize excerpts; no messages/script blocks; document sensitivity; future redaction | Review, grep reports |
| T14 | Supply-chain compromise | Dependency/template | Forged output/code execution | Low/Medium | 3 runtime deps; lockfile; CI; no postinstall; review diffs | `uv.lock`, `pip-audit` |
| T15 | Forged bundle (consistent hashes) | Attacker rewrites manifest + sources | False evidence | Medium | Hash is integrity only; no signature v0.1; document; future signing | Docs + review |
| T16 | Malicious catalog | `--catalog` points to hostile YAML | Code execution/DoS | Low | `yaml.safe_load`, size limit, schema validation, no constructors, exit 4 | YAML bomb/unknown keys |
| T17 | Report forgery after analysis | Local attacker edits report | Misleading reviewer | Medium | Deterministic report + instance IDs; reviewer re-runs; future signature | Docs |
| T18 | Zip slip | Future zip bundles | Path escape | Not v0.1 | Zip unsupported; reject `.zip`/`.lacuna.zip` | CLI test |

Likelihood/impact are qualitative; the table is a prioritization tool, not a
quantitative risk assessment.

---

## 4. Controls by component

### 4.1 Manifest and paths

- `security/paths.py`:
  - `validate_source_path(rel: str) -> PurePosixPath` rejects absolute paths,
    `..`, `.`, backslash, drive letters, NUL/control characters, trailing
    dot/space, reserved names, and empty components.
  - `safe_join(root: Path, rel: PurePosixPath, limits: Limits) -> Path` resolves
    and verifies containment; rejects symlinks/reparse points on the source and
    every parent.
  - Casefold collision detection across manifest paths.
  - No file reads before validation.
- Source IDs: regex, uniqueness, length.
- Duplicate JSON keys: reject via `object_pairs_hook`.
- NaN/Infinity: reject via `parse_constant`.
- Manifest size: 1 MiB before parse.
- Extra files: ignored, warning only; never parsed.

### 4.2 XML

- `defusedxml.ElementTree` only. No `xml.etree` fallback.
- Reject DTD, entities, XInclude, external references.
- `iterparse` with element clearing.
- Depth limit 128, file size limit, event cap, field cap.
- No XSLT, no schema fetching, no network.
- Malformed XML: source unavailable + `LAC-EV-013`; other sources continue.

### 4.3 JSON / JSONL

- File size cap before read.
- `json.loads` with `parse_constant` rejecting NaN/Infinity; duplicate key
  rejection for manifest (and for source JSON where feasible).
- Catch `RecursionError`, `UnicodeDecodeError`, `json.JSONDecodeError`.
- JSONL: line cap, line count cap, skip bad lines with warnings.
- No `pickle`, no `eval`, no dynamic object construction.

### 4.4 CSV

- `csv.reader` with field size limit (`csv.field_size_limit`).
- Row cap; line cap.
- No formula evaluation. If a value begins `=`, `+`, `-`, `@`, it is treated as
  text and escaped in reports.
- Header detection is positional; no locale-dependent assumptions.
- Invalid rows: skip + warning.

### 4.5 REG text

- Decode UTF-16LE/UTF-8 with explicit errors; no replacement.
- Line length and continuation caps.
- Whitelist of key prefixes; ignore others.
- Parse only `dword:`, `qword:`, quoted strings, and `hex:` for known values.
- No registry API calls, no hive parsing, no `reg import`.

### 4.6 YAML catalog

- `yaml.safe_load` only.
- File size cap 512 KiB; alias/anchor expansion bounded by schema depth and
  file size.
- Validate schema, required fields, operators, IDs, and finding references.
- Unknown keys → error (catalog is tool config, unlike bundle inputs).
- No arbitrary tags/constructors.
- Malformed catalog → exit 4, no partial analysis.

### 4.7 Reports

- HTML: Jinja2 with `autoescape=True` for `.html.j2`; every dynamic value goes
  through the template. No `|safe`.
- CSP meta: `default-src 'none'; style-src 'unsafe-inline'; img-src data:;
  base-uri 'none'; form-action 'none'`.
- No `<script>`, `<iframe>`, `<object>`, `<embed>`, external fonts/images/CSS.
- Documentation links are plain `<a href="https://...">` with
  `rel="noopener noreferrer"`; they do not load resources.
- Sanitize control characters/ANSI and truncate excerpts to 300 chars.
- Markdown: escape pipes, backticks, `<`, and control characters; no raw HTML.
- JSON: no analyst/bundle absolute paths, no environment variables, no
  unbounded raw data. Host-internal evidence paths are case data and must be
  escaped/capped, not silently removed.
- Console: strip ANSI/control; truncate; never print raw XML.

### 4.8 CLI and process execution

- `argparse`; no shell interpolation.
- `collect` invokes PowerShell with an argument list; no `shell=True`, no string
  concatenation of user data.
- Channel names validated by the collector; reject control characters and
  newlines before passing.
- `--catalog`, `-o`, and bundle paths resolved/validated.
- `--debug` prints tracebacks only for internal errors; bundle/parse failures
  print concise messages.
- No network calls; no telemetry; no update check.
- No `eval`, `exec`, `pickle`, `__import__` on bundle data.

### 4.9 Collector

Hard rules:

- Read-only: no `Clear-EventLog`, `Remove-EventLog`, `wevtutil cl`, `Set-Service`,
  `Stop-Service`, `Restart-Service`, registry writes, `Remove-Item` on host
  paths, or file writes outside `-OutputDir`.
- No execution of collected files, command lines, scripts, or URLs.
- No credential access, LSASS access, memory acquisition, or network calls.
- No `Invoke-Expression` on any collected/value data.
- Refuse to overwrite an existing `manifest.json` in the output directory.
- Create the output directory if absent; resolve it; write only under it.
- Write `manifest.json` last, after hashing every source.
- Record missing channels with a reason; do not silently skip.
- `-DryRun` writes nothing.
- Elevation is checked and recorded; the script continues with a warning if not
  elevated, recording access-denied channels.
- `Get-WinEvent` is used with a bounded time window and `-MaxEvents`; no
  unbounded loops.
- The script has `#requires -Version 5.1` and no PowerShell 7-only syntax.
- `$ErrorActionPreference = "Stop"` for setup, but per-channel errors are caught
  and recorded.

### 4.10 Supply chain

- Runtime deps fixed: `defusedxml`, `PyYAML`, `Jinja2`.
- `uv.lock` committed; reproducible install.
- CI runs `ruff`, `mypy`, `pytest`, and optionally `pip-audit`.
- No post-install scripts.
- Templates/catalog are package data, included in the wheel and reviewed.
- Build artifacts (`dist/`) are not committed.
- Release notes list dependency changes.

---

## 5. Privacy and data handling

- Reports contain hostnames, usernames, SIDs, file paths, event codes, and short
  excerpts. Treat them as sensitive case data.
- v0.1 does not redact automatically. Do not include full messages, script
  blocks, command lines beyond the excerpt cap, tokens, or credentials.
- The analyzer makes no network calls and writes no telemetry.
- Do not commit real reports or bundles to the repository.
- For hostile bundles, run the analyzer in a disposable VM or container with no
  network and no access to sensitive mounts. v0.1 is pure Python but parser
  bugs are possible.
- Share the bundle and report only through authorized case channels.

Future (post-v0.1): redaction profiles for users/paths/domains, report signing,
encrypted bundles.

---

## 6. Residual risks and limitations

1. **Unsigned manifest.** Hash verification detects accidental corruption but
   not a forger who rewrites both manifest and sources. A signed manifest or
   external timestamp is future work.
2. **Host lies.** A compromised host can produce consistent fake events and
   configuration. Lacuna cannot detect a lie that is internally consistent.
3. **Collector privilege.** Running as admin increases the impact of a collector
   bug. The script is deliberately small and read-only, but review is required.
4. **Parser 0-days.** Limits and `defusedxml` reduce risk, not eliminate it. Use
   a disposable environment for hostile bundles.
5. **PII.** Reports can contain sensitive identifiers; no automatic redaction in
   v0.1.
6. **Report forgery.** A local attacker can edit a report; instance IDs help
   detect accidental changes but are not signatures.
7. **No admissibility claim.** Chain of custody, tool validation, and legal
   requirements are the examiner's responsibility.
8. **Heuristic findings.** A false positive is a security/quality risk for the
   analyst; the alternatives and confidence rubric mitigate but do not remove
   it.
9. **Denial of analysis.** A hostile bundle can still consume CPU/disk within the
   configured limits; the CLI should fail cleanly, not hang.
10. **Catalog trust.** A custom catalog is code-like configuration; only use
    catalogs you trust. It is validated but not sandboxed beyond safe YAML.

---

## 7. Security test plan

A5 implements and A7 reviews:

- XXE, entity expansion, deep nesting, external entity canary.
- Path traversal, absolute path, symlink/junction, case collision, ADS, reserved
  names, encoded traversal.
- Oversized manifest/source/field/line, event cap, recursion.
- Malformed XML/JSON/CSV/REG/JSONL/YAML; no traceback.
- YAML alias bomb, unknown keys, invalid operators, broken finding reference.
- HTML injection in host, user, channel, fields, facts, alternatives,
  recommendations; assert escaped and CSP present.
- ANSI/terminal injection; assert stripped.
- CSV formula strings; assert escaped in Markdown/HTML.
- Output inside bundle refused; symlink output refused.
- Unlisted file ignored, not parsed.
- Hash mismatch fail-closed and `--allow-unverified` path.
- No network: monkeypatch `socket.socket` to raise; analyze a bundle; no call.
- No process execution: monkeypatch `subprocess.run`, `os.system`,
  `os.spawn*` to raise; analyze; no call.
- Collector static checks and smoke containment.
- `pip-audit` (optional, report only).

Tests must assert the absence of side effects, not just the error message.

---

## 8. Code review checklist (A7)

- Every parser has size/row/field limits and a per-source exception boundary.
- No `xml.etree` import outside `defusedxml`; no `yaml.load`.
- No `eval`/`exec`/`pickle`/`shell=True`/`Invoke-Expression`.
- No path join without `safe_join`; no symlink following.
- No output inside the bundle; atomic writes.
- Every HTML dynamic value is inside an autoescaped template; no `|safe`.
- CSP present; no `<script>`/external assets.
- Evidence excerpts sanitized and capped.
- Console output strips ANSI/control.
- No analyst/bundle absolute paths or environment data in report JSON;
  host-internal evidence paths are allowed.
- Collector contains no destructive command; writes only under output.
- Dependency list unchanged or approved; lockfile consistent.
- Tests cover positive, negative, and malformed paths.
- Report language does not assert compromise/intent.
- Findings all have evidence; no finding from absence without a witness.

---

## 9. Vulnerability disclosure

- `SECURITY.md` (A6) states: do not open a public issue for a vulnerability;
  contact the maintainer through the repository's private security advisory;
  include a minimal bundle, command, version, and impact; allow 90 days before
  disclosure.
- No bug bounty is implied.
- Fixes get a regression test in `tests/security/`.
- A vulnerability in a dependency is handled via `uv.lock` update and release
  notes.

---

## 10. Security acceptance for v0.1

- No open critical/high issue from A5/A7.
- All security tests pass.
- Hash mismatch fails closed.
- Path traversal/symlink tests cannot read outside the bundle.
- No network or child process during analysis (tested).
- HTML report has no active content or external assets.
- Collector has no destructive command and refuses overwrite.
- Reports contain no absolute local paths.
- Residual risks are documented in `docs/11-risks.md`.

---

## 11. References

- OWASP XML External Entity Prevention Cheat Sheet.
  https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html
- OWASP Cross Site Scripting Prevention Cheat Sheet.
  https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- OWASP OS Command Injection Defense Cheat Sheet.
  https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
- `defusedxml` documentation.
  https://github.com/tiran/defusedxml
- Jinja2 autoescape documentation.
  https://jinja.palletsprojects.com/en/stable/api/#autoescaping
- CWE-22 (Path Traversal), CWE-79 (XSS), CWE-611 (XXE), CWE-400 (Resource
  Consumption).
  https://cwe.mitre.org/
- NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident
  Response.
  https://csrc.nist.gov/pubs/sp/800/86/final
