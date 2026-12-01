# Lacuna design notes

Lacuna is a source-centric evidence trust layer for Windows DFIR. It assesses whether the collected sources can support a timeline or other downstream analysis. The product goals, frozen interfaces, and detailed data model live in the [product definition](01-product.md), [architecture](03-architecture.md), and [domain contract](02-domain.md).

## Architecture and data flow

The implementation keeps verification, parsing, analysis, and reporting separate:

```text
bundle → verify paths/hashes → parse each source → facts/event index
       → expectations + direct analyzers → findings/coverage → reports
```

Verification fails closed for malformed manifests, path escapes, and hash mismatches. Parsers handle sources independently so one malformed file does not stop analysis of other sources. Expectations and direct analyzers use the normalized event and fact model; report writers consume the report model. See [architecture and interfaces](03-architecture.md).

## Design choices

- **Categorical trust:** trusted, degraded, suppressed, and unavailable have distinct meanings and reasons. A percentage score would imply precision the evidence cannot support.
- **Text exports:** v0.1 handles native text exports and normalized event JSONL. Binary EVTX and registry parsing are deferred; text inputs are inspectable and testable without real host data.
- **Offline and deterministic:** analysis has no network behavior. Time is explicit through `--now`; sorted data and stable IDs support reproducible reports.
- **Evidence-linked findings:** every finding cites an event, artifact, fact, or integrity issue and states limitations and benign alternatives. Missing data yields indeterminate analysis where appropriate.

## Interfaces and extension points

Public data models, parser/analyzer/report protocols, source-kind strings, finding IDs, CLI flags, exit codes, and report schemas are frozen for v0.1. Review [the architecture contract](03-architecture.md) and [decision records](10-decisions.md) before proposing an interface change.

To add a parser, define behavior and size limits for one supported source kind, register it through the ingest registry, and add valid, malformed, empty, encoding, and boundary tests using synthetic builders. To add an expectation, extend the validated catalog schema only with approval, define its facts and indeterminate conditions, and test satisfied, unsatisfied, and unavailable cases. A new finding needs evidence references, alternatives, limitations, a stable ID, and positive/negative scenarios. A report format must preserve the report model and deterministic serialization.

Do not execute bundle content, fetch external schemas, add runtime dependencies, or silently revise a frozen contract.

## Testing and security

Tests are layered across unit, CLI integration, golden, security, performance, and Windows collector behavior. The synthetic scenario matrix in [test strategy](07-testing.md) covers clear events, weakened policy, service stops, gaps, retention, missing events, collection failures, parse failures, and integrity failures.

The analyzer treats bundles and report values as untrusted. Path containment, hash verification, parser limits, safe XML/YAML, escaping, and side-effect tests implement the threat model in [security](08-security.md). Security controls reduce risk but do not make a parser bug impossible; review [known risks](11-risks.md).

## Deliberately deferred

Binary EVTX and registry parsing, zipped bundles, report signing, redaction profiles, a GUI, databases, live response, fleet collection, cloud APIs, LLM use, and claim-level verification are outside v0.1. See [decision records](10-decisions.md) and the [roadmap](09-roadmap.md); these are not release promises.
