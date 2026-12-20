import argparse
import json
import sys

from Lacuna.cli_commands._support import _safe_text
from lacuna.errors import EXIT_USAGE


def _explain(args: argparse.Namespace) -> int:
    try:
        data = json.loads(args.report.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("schema") != "lacuna.report/1":
            raise ValueError("invalid Lacuna report")
        findings = data.get("findings")
        if not isinstance(findings, list):
            raise ValueError("invalid Lacuna report")
        finding = next(
            (
                item
                for item in findings
                if isinstance(item, dict) and item.get("instance_id") == args.instance_id
            ),
            None,
        )
        if finding is None:
            raise ValueError(f"unknown finding instance ID: {args.instance_id}")
        for field in (
            "affected_sources",
            "alternatives",
            "recommendations",
            "attack",
            "references",
        ):
            values = finding.get(field, [])
            if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
                raise ValueError("invalid Lacuna report finding")
        if not isinstance(finding.get("facts", {}), dict):
            raise ValueError("invalid Lacuna report finding")
        evidence = finding.get("evidence", [])
        if not isinstance(evidence, list) or any(not isinstance(ref, dict) for ref in evidence):
            raise ValueError("invalid Lacuna report finding")
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        print(f"error: {_safe_text(exc)}", file=sys.stderr)
        return EXIT_USAGE
    if args.json:
        print(json.dumps(finding, ensure_ascii=False, sort_keys=True, indent=2) + "\n", end="")
        return 0
    print(f"{_safe_text(finding.get('instance_id', ''))} — {_safe_text(finding.get('title', ''))}")
    print(
        f"Severity: {_safe_text(finding.get('severity', ''))} | "
        f"Confidence: {_safe_text(finding.get('confidence', ''))} | "
        f"Category: {_safe_text(finding.get('category', ''))}"
    )
    print(
        "Affected sources: "
        + ", ".join(_safe_text(value) for value in finding.get("affected_sources", []))
    )
    if finding.get("trust_effect") is not None:
        print(f"Trust effect: {_safe_text(finding.get('trust_effect'))}")
    print("\nSummary")
    print(f"  {_safe_text(finding.get('summary', ''))}")
    print("\nWhy it matters")
    print(f"  {_safe_text(finding.get('why_it_matters', ''))}")
    print("\nEvidence")
    for ref in finding.get("evidence", []):
        print(
            f"  [{_safe_text(ref.get('kind', ''))}] "
            f"{_safe_text(ref.get('timestamp_utc') or '')} "
            f"{_safe_text(ref.get('source_id') or '')} {_safe_text(ref.get('ref', ''))}"
        )
        print(f"          {_safe_text(ref.get('label', ''))}")
        if ref.get("excerpt"):
            print(f"          {_safe_text(ref['excerpt'], 300)}")
    print("\nFacts")
    for key, value in sorted(finding.get("facts", {}).items()):
        print(f"  {_safe_text(key)}: {_safe_text(value)}")
    print("\nAlternatives")
    for value in finding.get("alternatives", []):
        print(f"  - {_safe_text(value)}")
    print("\nRecommendations")
    for value in finding.get("recommendations", []):
        print(f"  - {_safe_text(value)}")
    if finding.get("attack"):
        print("\nATT&CK")
        print("  " + ", ".join(_safe_text(value) for value in finding["attack"]))
    if finding.get("references"):
        print("\nReferences")
        for value in finding["references"]:
            print(f"  {_safe_text(value)}")
    return 0
