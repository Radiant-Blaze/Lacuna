from pathlib import Path

from lacuna.errors import IntegrityError
from lacuna.ingest._decode import read_jsonl
from lacuna.ingest.base import ParseContext, ParseResult
from lacuna.model.bundle import SourceRef
from lacuna.model.events import EvidenceEvent, ParseWarning
from lacuna.util.ids import event_uid
from lacuna.util.time import parse_utc


class JsonlEventsParser:
    kind = "jsonl_events"
    priority = 10

    def parse(self, source: SourceRef, path: Path, ctx: ParseContext) -> ParseResult:
        result = ParseResult()
        unknown_keys_warned = False
        event_count = 0
        ordinal = 0
        try:
            rows = read_jsonl(path, ctx.limits, source=source)
            for line_number, value, line_error in rows:
                if value is None:
                    if line_error:
                        result.warnings.append(
                            ParseWarning(
                                source.id,
                                "malformed_record",
                                line_error,
                                f"jsonl:{line_number}",
                                "warning",
                            )
                        )
                    continue
                if not isinstance(value, dict):
                    result.warnings.append(
                        ParseWarning(
                            source.id,
                            "malformed_record",
                            "JSONL line must be an object",
                            f"jsonl:{line_number}",
                            "warning",
                        )
                    )
                    continue
                if not unknown_keys_warned:
                    allowed = {
                        "timestamp_utc",
                        "channel",
                        "provider",
                        "event_code",
                        "record_id",
                        "computer",
                        "user",
                        "record_uid",
                        "fields",
                    }
                    if set(value) - allowed:
                        result.warnings.append(
                            ParseWarning(
                                source.id,
                                "unknown_keys",
                                "JSONL line contains unknown keys",
                                f"jsonl:{line_number}",
                                "info",
                            )
                        )
                        unknown_keys_warned = True
                ordinal += 1
                raw_timestamp = value.get("timestamp_utc")
                fields_value = value.get("fields")
                if not isinstance(raw_timestamp, str) or not isinstance(fields_value, dict):
                    result.warnings.append(
                        ParseWarning(
                            source.id,
                            "malformed_record",
                            "timestamp_utc and fields are required",
                            f"jsonl:{line_number}",
                            "warning",
                        )
                    )
                    continue
                try:
                    timestamp = parse_utc(raw_timestamp)
                except ValueError as exc:
                    result.warnings.append(
                        ParseWarning(
                            source.id,
                            "malformed_record",
                            str(exc),
                            f"jsonl:{line_number}",
                            "warning",
                        )
                    )
                    continue
                fields: dict[str, str] = {}
                field_ignored = False
                for index, (name, field_value) in enumerate(fields_value.items()):
                    del index
                    if len(fields) >= ctx.limits.fields_per_event:
                        field_ignored = True
                        continue
                    if not isinstance(name, str):
                        field_ignored = True
                        continue
                    if isinstance(field_value, (dict, list)):
                        field_ignored = True
                        continue
                    coerced = str(field_value).strip()
                    coerced = coerced.replace("\x00", "\ufffd")
                    if len(coerced) > ctx.limits.field_chars:
                        coerced = coerced[: ctx.limits.field_chars - 1] + "…"
                        field_ignored = True
                    fields[name] = coerced
                if field_ignored:
                    result.warnings.append(
                        ParseWarning(
                            source.id,
                            "field_limit",
                            "some JSONL fields were ignored or truncated",
                            f"jsonl:{line_number}",
                            "warning",
                        )
                    )
                event_code = value.get("event_code")
                if isinstance(event_code, bool) or not isinstance(event_code, int):
                    event_code = None
                record_id = value.get("record_id")
                if isinstance(record_id, bool) or not isinstance(record_id, int):
                    record_id = None
                record_uid_value = value.get("record_uid")
                if isinstance(record_uid_value, str) and record_uid_value:
                    record_uid = record_uid_value
                elif record_id is not None:
                    record_uid = f"record_id:{record_id}"
                else:
                    record_uid = f"ordinal:{ordinal}"
                channel = value.get("channel")
                if not isinstance(channel, str):
                    channel = source.channel
                provider = value.get("provider")
                if not isinstance(provider, str):
                    provider = None
                computer = value.get("computer")
                if not isinstance(computer, str):
                    computer = None
                user = value.get("user")
                if not isinstance(user, str):
                    user = None
                if event_count >= ctx.limits.events_per_source:
                    result.warnings.append(
                        ParseWarning(
                            source.id,
                            "event_limit",
                            f"event limit exceeded ({ctx.limits.events_per_source})",
                            f"jsonl:{line_number}",
                            "warning",
                        )
                    )
                    break
                event = EvidenceEvent(
                    event_uid=event_uid(source.id, record_uid),
                    source_id=source.id,
                    source_kind=source.kind,
                    timestamp_utc=timestamp,
                    timestamp_raw=raw_timestamp,
                    channel=channel,
                    provider=provider,
                    event_code=event_code,
                    record_id=record_id,
                    record_uid=record_uid,
                    computer=computer,
                    user_sid=None,
                    user_name=user,
                    fields=fields,
                    raw_ref=f"jsonl:{line_number}",
                    parse_confidence=1.0 if event_code is not None else 0.6,
                )
                if ctx.event_sink is None:
                    result.events.append(event)
                else:
                    ctx.event_sink(event)
                event_count += 1
        except IntegrityError:
            raise
        except Exception as exc:
            result.warnings.append(
                ParseWarning(source.id, "parser_exception", str(exc), None, "error")
            )
        result.events.sort(
            key=lambda event: (event.timestamp_utc, event.source_id, event.record_uid)
        )
        return result
