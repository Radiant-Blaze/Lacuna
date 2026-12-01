from io import BytesIO
from pathlib import Path
from typing import Any

from lacuna.errors import BundleError
from lacuna.ingest._decode import read_source_bytes
from lacuna.ingest.base import ParseContext, ParseResult
from lacuna.model.bundle import SourceRef
from lacuna.model.events import EvidenceEvent, ParseWarning
from lacuna.security.safe_xml import iterparse
from lacuna.util.ids import event_uid
from lacuna.util.time import parse_utc


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].rsplit(":", 1)[-1]


def _child(element: Any, path: tuple[str, ...]) -> Any | None:
    current = element
    for name in path:
        current = next(
            (child for child in list(current) if _local_name(child.tag) == name),
            None,
        )
        if current is None:
            return None
    return current


def _text(element: Any, path: tuple[str, ...]) -> str | None:
    found = _child(element, path)
    if found is None or found.text is None:
        return None
    value = found.text.strip()
    return value or None


def _warning(source_id: str, code: str, message: str, raw_ref: str | None = None) -> ParseWarning:
    return ParseWarning(source_id, code, message, raw_ref, "warning")


class EvtxXmlParser:
    kind = "evtx_xml"
    priority = 10

    def parse(self, source: SourceRef, path: Path, ctx: ParseContext) -> ParseResult:
        result = ParseResult()
        data = read_source_bytes(path, ctx.limits, source=source)
        ordinal = 0
        event_count = 0
        event_limit_warned = False
        field_limit_warned = False
        try:
            for event_type, element in iterparse(BytesIO(data), limits=ctx.limits):
                if event_type != "end" or _local_name(element.tag) != "Event":
                    continue
                ordinal += 1
                raw_ref = f"xml:Event[{ordinal}]"
                if event_count >= ctx.limits.events_per_source:
                    if not event_limit_warned:
                        result.warnings.append(
                            _warning(
                                source.id,
                                "event_limit",
                                f"event limit exceeded ({ctx.limits.events_per_source})",
                                raw_ref,
                            )
                        )
                        event_limit_warned = True
                    element.clear()
                    continue

                time_text = None
                system = _child(element, ("System",))
                if system is not None:
                    time_element = next(
                        (
                            child
                            for child in list(system)
                            if _local_name(child.tag) == "TimeCreated"
                        ),
                        None,
                    )
                    if time_element is not None:
                        time_text = time_element.attrib.get("SystemTime")
                if not time_text:
                    result.warnings.append(
                        _warning(
                            source.id, "malformed_record", "event has no valid timestamp", raw_ref
                        )
                    )
                    element.clear()
                    continue
                try:
                    timestamp = parse_utc(time_text)
                except (TypeError, ValueError) as exc:
                    result.warnings.append(
                        _warning(source.id, "malformed_record", str(exc), raw_ref)
                    )
                    element.clear()
                    continue

                code_text = _text(element, ("System", "EventID"))
                event_code: int | None = None
                parse_confidence = 1.0
                if code_text is not None:
                    try:
                        event_code = int(code_text)
                    except ValueError:
                        result.warnings.append(
                            _warning(
                                source.id,
                                "malformed_record",
                                "event code is not an integer",
                                raw_ref,
                            )
                        )
                else:
                    parse_confidence = 0.6

                record_text = _text(element, ("System", "EventRecordID"))
                record_id: int | None = None
                if record_text is not None:
                    try:
                        record_id = int(record_text)
                    except ValueError:
                        record_id = None
                record_uid = (
                    f"event_record_id:{record_id}"
                    if record_id is not None
                    else f"ordinal:{ordinal}"
                )

                channel = _text(element, ("System", "Channel")) or source.channel
                provider_element = _child(element, ("System", "Provider"))
                provider = (
                    provider_element.attrib.get("Name") if provider_element is not None else None
                )
                computer = _text(element, ("System", "Computer"))
                security = _child(element, ("System", "Security"))
                user_sid = security.attrib.get("UserID") if security is not None else None

                fields: dict[str, str] = {}
                ignored_fields = False
                for data in element.iter():
                    local = _local_name(data.tag)
                    if local == "Data" and "Name" in data.attrib:
                        name = data.attrib["Name"]
                        value = (data.text or "").strip()
                        if len(fields) >= ctx.limits.fields_per_event:
                            ignored_fields = True
                            continue
                        if len(value) > ctx.limits.field_chars:
                            ignored_fields = True
                            value = value[: ctx.limits.field_chars - 1] + "…"
                        fields[name] = value
                    elif (
                        local not in {"Event", "System", "EventData", "UserData"}
                        and "Name" not in data.attrib
                    ):
                        name = local
                        value = (data.text or "").strip()
                        if name and len(fields) < ctx.limits.fields_per_event:
                            if len(value) > ctx.limits.field_chars:
                                ignored_fields = True
                                value = value[: ctx.limits.field_chars - 1] + "…"
                            fields[name] = value
                        else:
                            ignored_fields = True
                if ignored_fields and not field_limit_warned:
                    result.warnings.append(
                        _warning(
                            source.id,
                            "field_limit",
                            "some event fields were ignored or truncated",
                            raw_ref,
                        )
                    )
                    field_limit_warned = True

                user_name: str | None = None
                for name in ("TargetUserName", "SubjectUserName", "User"):
                    if fields.get(name):
                        user_name = fields[name]
                        break
                if user_name is None:
                    for data in element.iter():
                        if _local_name(data.tag) == "SubjectUserName" and data.text:
                            user_name = data.text.strip()
                            break

                event = EvidenceEvent(
                    event_uid=event_uid(source.id, record_uid),
                    source_id=source.id,
                    source_kind=source.kind,
                    timestamp_utc=timestamp,
                    timestamp_raw=time_text,
                    channel=channel,
                    provider=provider,
                    event_code=event_code,
                    record_id=record_id,
                    record_uid=record_uid,
                    computer=computer,
                    user_sid=user_sid,
                    user_name=user_name,
                    fields=fields,
                    raw_ref=raw_ref,
                    parse_confidence=parse_confidence,
                )
                if ctx.event_sink is None:
                    result.events.append(event)
                else:
                    ctx.event_sink(event)
                event_count += 1
                element.clear()
        except BundleError as exc:
            result.warnings.append(
                ParseWarning(source.id, "malformed_xml", str(exc), None, "error")
            )
        result.events.sort(
            key=lambda event: (event.timestamp_utc, event.source_id, event.record_uid)
        )
        return result
