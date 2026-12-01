from lacuna.model.events import EvidenceEvent
from lacuna.model.findings import EvidenceRef


def event_evidence(event: EvidenceEvent, label: str) -> EvidenceRef:
    return EvidenceRef(
        "event",
        event.source_id,
        event.record_uid or event.raw_ref,
        event.timestamp_utc,
        label,
        None,
    )
