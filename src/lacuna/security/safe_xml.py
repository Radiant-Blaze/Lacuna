from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

from defusedxml import ElementTree  # type: ignore[import-untyped]

from lacuna.errors import BundleError
from lacuna.security.limits import Limits

XmlSource = str | bytes | Path | IO[bytes]


def iterparse(
    source: XmlSource,
    *,
    events: tuple[str, ...] = ("start", "end"),
    limits: Limits | None = None,
) -> Iterator[tuple[str, Any]]:
    depth = 0
    maximum_depth = (limits or Limits()).xml_nesting
    try:
        iterator = ElementTree.iterparse(
            source,
            events=events,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
        for event, element in iterator:
            if event == "start":
                depth += 1
                if depth > maximum_depth:
                    raise BundleError(f"XML nesting exceeds limit ({maximum_depth})")
            elif event == "end":
                depth -= 1
            yield event, element
    except BundleError:
        raise
    except Exception as exc:
        raise BundleError(f"unsafe or malformed XML: {exc}") from exc
