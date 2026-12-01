from datetime import UTC, datetime
from pathlib import Path

from lacuna.ingest._decode import ParseError, read_json
from lacuna.ingest.base import ParseContext, ParseResult
from lacuna.model.artifacts import ArtifactRecord
from lacuna.model.bundle import SourceRef
from lacuna.model.events import ParseWarning
from lacuna.util.ids import artifact_id
from lacuna.util.time import parse_utc


class FileListingJsonParser:
    kind = "file_listing_json"
    priority = 10

    def parse(self, source: SourceRef, path: Path, ctx: ParseContext) -> ParseResult:
        result = ParseResult()
        try:
            value = read_json(path, ctx.limits, source=source)
        except (ParseError, ValueError) as exc:
            result.warnings.append(
                ParseWarning(source.id, "malformed_json", str(exc), None, "error")
            )
            return result
        if not isinstance(value, dict):
            result.warnings.append(
                ParseWarning(
                    source.id,
                    "schema_mismatch",
                    "file listing root must be an object",
                    None,
                    "error",
                )
            )
            return result
        if value.get("schema") != "lacuna.file_listing/1":
            result.warnings.append(
                ParseWarning(
                    source.id, "schema_mismatch", "expected lacuna.file_listing/1", None, "error"
                )
            )
            return result
        artifact = value.get("artifact")
        if artifact != "prefetch":
            result.warnings.append(
                ParseWarning(
                    source.id,
                    "info",
                    f"unsupported generic artifact type: {artifact!s}",
                    None,
                    "info",
                )
            )
        files = value.get("files")
        if not isinstance(files, list):
            result.warnings.append(
                ParseWarning(source.id, "schema_mismatch", "files must be an array", None, "error")
            )
            return result
        earliest: datetime | None = None
        latest: datetime | None = None
        for index, item in enumerate(files):
            if not isinstance(item, dict):
                result.warnings.append(
                    ParseWarning(
                        source.id,
                        "malformed_record",
                        f"file {index} is not an object",
                        f"file[{index}]",
                        "warning",
                    )
                )
                continue
            name = item.get("name")
            if not isinstance(name, str) or not name:
                result.warnings.append(
                    ParseWarning(
                        source.id,
                        "malformed_record",
                        f"file {index} has no name",
                        f"file[{index}]",
                        "warning",
                    )
                )
                continue
            file_path = item.get("path")
            if not isinstance(file_path, str):
                file_path = None
            timestamp: datetime | None = None
            modified = item.get("modified_utc")
            if modified is not None:
                if not isinstance(modified, str):
                    result.warnings.append(
                        ParseWarning(
                            source.id,
                            "malformed_record",
                            f"modified_utc is not a string for {name}",
                            f"file[{index}]",
                            "warning",
                        )
                    )
                else:
                    try:
                        timestamp = parse_utc(modified)
                    except ValueError as exc:
                        result.warnings.append(
                            ParseWarning(
                                source.id, "malformed_record", str(exc), f"file[{index}]", "warning"
                            )
                        )
            attributes: dict[str, str] = {}
            for key in ("size", "created_utc", "accessed_utc"):
                item_value = item.get(key)
                if item_value is not None:
                    attributes[key] = str(item_value)
            artifact_id_value = artifact_id(source.id, "prefetch_file", file_path or name)
            result.artifacts.append(
                ArtifactRecord(
                    artifact_id=artifact_id_value,
                    source_id=source.id,
                    kind="prefetch_file",
                    name=name,
                    path=file_path,
                    timestamp_utc=timestamp,
                    attributes=attributes,
                )
            )
            if timestamp is not None:
                earliest = timestamp if earliest is None or timestamp < earliest else earliest
                latest = timestamp if latest is None or timestamp > latest else latest
        result.artifacts.sort(
            key=lambda record: (
                record.timestamp_utc or datetime.min.replace(tzinfo=UTC),
                record.source_id,
                record.artifact_id,
            )
        )
        if artifact == "prefetch":
            result.facts["artifact.prefetch.count"] = len(result.artifacts)
            result.facts["artifact.prefetch.earliest_utc"] = earliest
            result.facts["artifact.prefetch.latest_utc"] = latest
        return result
