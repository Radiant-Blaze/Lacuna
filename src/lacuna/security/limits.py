from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Limits:
    manifest_bytes: int = 1 * 1024 * 1024
    source_bytes: int = 512 * 1024 * 1024
    total_source_bytes: int = 2 * 1024 * 1024 * 1024
    events_per_source: int = 1_000_000
    events_total: int = 1_000_000
    field_chars: int = 8_192
    fields_per_event: int = 512
    line_chars: int = 1 * 1024 * 1024
    findings_retained: int = 500
    evidence_refs_per_finding: int = 10
    excerpt_chars: int = 300
    xml_nesting: int = 128
