# Lacuna

**Evidence trust analysis for Windows DFIR.**

> Before you trust a timeline, know which telemetry was blind, when it was
> blind, and what evidence proves it.

Lacuna is an offline, read-only DFIR tool. It consumes a **Lacuna bundle** — a
directory of native Windows exports plus a SHA-256 manifest — and produces an
explainable assessment of evidence trust: source inventory, timeline gaps,
cleared logs, weakened audit policy, missing process/PowerShell telemetry,
cross-source disagreement, and collection blind spots.

It does not extract every artifact and it does not replace a timeline explorer.
It is the trust layer that runs before, or alongside, timeline and claim
analysis.

## Status

**Design complete; implementation pending.** This repository currently contains
the product research, specification, architecture, test strategy, security
threat model, and agent task files. Code is intentionally absent. The build is
executed by supervised agents using `AGENTS.md`, `docs/`, and `agents/`.

Do not treat any command or report format below as implemented until
`STATE.md` shows the corresponding gate as `PASS`.

## The problem

DFIR tools answer "what happened?" by parsing and correlating artifacts. They
implicitly assume the evidence is complete and trustworthy. Attackers clear
logs, weaken audit policy, stop telemetry services, and delete artifacts.
Analysts then read "no event" as "no activity".

Lacuna separates three questions:

1. **Was the source collected and intact?** (integrity)
2. **Did it cover the investigation window?** (coverage)
3. **Should the expected evidence exist, given observed activity and host
   configuration?** (expectations)

Only then does it state what the evidence can and cannot support.

## Planned v0.1 surface

```text
lacuna verify BUNDLE
lacuna sources BUNDLE
lacuna analyze BUNDLE -o OUT --format json,md,html
lacuna explain REPORT.json INSTANCE_ID
lacuna catalog
lacuna collect --out DIR --start ISO8601 --end ISO8601   # Windows, read-only
```

Inputs: EVTX XML exports, `auditpol /r` CSV, channel-state JSON, host-snapshot
JSON, Prefetch file listings, targeted `.reg` exports, and normalized JSONL.
Outputs: `report.json`, `report.md`, `report.html` (self-contained, no external
assets, no JavaScript).

## Design principles

- **Evidence over narrative.** Every finding cites events, artifacts, facts, or
  an integrity failure.
- **Absence is a finding, not a clean result.**
- **No pseudo-precision.** Categorical trust states with reasons, not a magic
  score.
- **Offline and deterministic.** No network, no telemetry, no LLM calls;
  byte-identical output for the same bundle and `--now`.
- **Read-only by construction.** The collector exports; it never modifies the
  host.
- **Honest limits.** Heuristics are labeled as heuristics; the tool is decision
  support, not proof of compromise or legal admissibility.

## Documentation

| Document | Contents |
|---|---|
| `AGENTS.md` | Operating contract for implementation agents |
| `SUPERVISOR.md` | Wave-by-wave runbook for the human supervisor |
| `STATE.md` | Gate and status board |
| `docs/00-research.md` | Landscape, candidate evaluation, choice |
| `docs/01-product.md` | Vision, users, scope, metrics |
| `docs/02-domain.md` | Evidence-trust model, Windows facts, rules |
| `docs/03-architecture.md` | Components, interfaces, data flow |
| `docs/04-bundle-format.md` | Bundle and source schemas |
| `docs/05-findings.md` | Finding catalog and language |
| `docs/06-cli-ux.md` | Commands, exits, report UX |
| `docs/07-testing.md` | Fixtures, scenarios, gates |
| `docs/08-security.md` | Threat model and hardening |
| `docs/09-roadmap.md` | Waves, dependencies, backlog |
| `docs/10-decisions.md` | Architecture decision records |
| `docs/11-risks.md` | Risks, limitations, open questions |
| `docs/12-glossary.md` | Terms |
| `agents/` | One self-contained task per implementation agent |
| `prompts/` | Master prompt, per-slice worker prompts, gate-verifier prompt |
| `SECURITY.md` | Vulnerability disclosure policy (added by the release agent) |
| `reports/` | Agent evidence reports and review template |

## Non-goals for v0.1

Binary EVTX/registry parsing, zip bundles, a GUI or dashboard, a database, LLM
assistance, Sigma conversion, live response, fleet management, cloud APIs,
claim-level verification, and legal admissibility certification. See
`docs/09-roadmap.md` for the post-v0.1 backlog.

## Authorization

Use the collector only on hosts you own or are explicitly authorized to examine.
The collector is read-only; the analyzer never executes content from a bundle.

## License

Apache-2.0. The `LICENSE` file is added by the release agent (A6).
