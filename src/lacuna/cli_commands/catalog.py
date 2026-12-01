import argparse
import json
import sys
import traceback

from lacuna.analyze.expectations import load_catalog
from lacuna.analyze.findings_catalog import FINDING_DEFS
from lacuna.cli_commands._support import _safe_text
from lacuna.errors import LacunaError


def _catalog(args: argparse.Namespace) -> int:
    try:
        catalog = load_catalog(args.catalog)
    except LacunaError as exc:
        print(f"error: {_safe_text(exc)}", file=sys.stderr)
        return exc.exit_code
    except Exception as exc:
        if args.debug:
            traceback.print_exc()
        else:
            print(f"error: cannot load catalog: {_safe_text(exc)}", file=sys.stderr)
        return 4
    if args.json:
        document = {
            "schema": "lacuna.catalog/1",
            "catalog_version": catalog.version,
            "catalog_sha256": catalog.sha256,
            "expectations": [
                {
                    "id": item.id,
                    "kind": item.kind,
                    "title": item.title,
                    "finding": item.finding,
                }
                for item in catalog.expectations
            ],
            "findings": [
                {
                    "id": finding_id,
                    "title": definition["title"],
                    "category": (
                        definition["category"].value
                        if hasattr(definition["category"], "value")
                        else str(definition["category"])
                    ),
                    "default_severity": (
                        definition["default_severity"].value
                        if hasattr(definition["default_severity"], "value")
                        else str(definition["default_severity"])
                    ),
                    "default_confidence": (
                        definition["default_confidence"].value
                        if hasattr(definition["default_confidence"], "value")
                        else str(definition["default_confidence"])
                    ),
                }
                for finding_id, definition in sorted(FINDING_DEFS.items())
            ],
        }
        print(json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + "\n", end="")
        return 0
    print(f"Catalog: lacuna.expectations/1 (version {catalog.version}, sha256 {catalog.sha256})")
    print(f"Expectations ({len(catalog.expectations)})")
    for item in catalog.expectations:
        finding = item.finding or "-"
        print(f"  {item.id:<20} {item.kind:<14} -> {finding:<12} {_safe_text(item.title)}")
    print(f"Finding types ({len(FINDING_DEFS)})")
    for finding_id, definition in sorted(FINDING_DEFS.items()):
        severity = getattr(definition["default_severity"], "value", definition["default_severity"])
        category = getattr(definition["category"], "value", definition["category"])
        print(f"  {finding_id}  {severity:<8} {category:<13} {_safe_text(definition['title'])}")
    return 0
