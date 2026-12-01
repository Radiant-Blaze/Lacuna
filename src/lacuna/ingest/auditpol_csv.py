import csv
import io
from pathlib import Path

from lacuna.ingest._decode import ParseError, decode_text, read_source_bytes
from lacuna.ingest.base import ParseContext, ParseResult
from lacuna.model.bundle import SourceRef
from lacuna.model.events import ParseWarning

PROCESS_GUID = "{0CCE922B-69AE-11D9-BED3-505054503030}"
LOGON_GUID = "{0CCE9215-69AE-11D9-BED3-505054503030}"


def _normalize_guid(value: str) -> str | None:
    stripped = value.strip()
    if len(stripped) == 38 and stripped.startswith("{") and stripped.endswith("}"):
        return stripped.upper()
    if len(stripped) == 36:
        return ("{" + stripped + "}").upper()
    return None


class AuditpolCsvParser:
    kind = "auditpol_csv"
    priority = 20

    def parse(self, source: SourceRef, path: Path, ctx: ParseContext) -> ParseResult:
        result = ParseResult()
        try:
            data = read_source_bytes(path, ctx.limits, source=source)
            text = decode_text(data, kind="csv")
            stream = io.StringIO(text, newline="")
            csv.field_size_limit(ctx.limits.field_chars)
            reader = csv.reader(stream)
            usable = 0
            process_inclusion: str | None = None
            logon_inclusion: str | None = None
            for row_number, row in enumerate(reader, start=1):
                if not row or all(not cell.strip() for cell in row):
                    continue
                if len(row) < 6:
                    result.warnings.append(
                        ParseWarning(
                            source.id,
                            "malformed_record",
                            f"CSV row {row_number} has fewer than six columns",
                            f"csv:{row_number}",
                            "warning",
                        )
                    )
                    continue
                first_guid = _normalize_guid(row[3])
                if row_number == 1 and first_guid is None:
                    continue
                if first_guid is None:
                    result.warnings.append(
                        ParseWarning(
                            source.id,
                            "malformed_record",
                            f"CSV row {row_number} has an invalid Subcategory GUID",
                            f"csv:{row_number}",
                            "warning",
                        )
                    )
                    continue
                usable += 1
                name = row[2].strip()
                target = row[1].strip()
                inclusion = row[4].strip()
                result.facts[f"audit.setting.{first_guid}"] = inclusion
                result.facts[f"audit.name.{first_guid}"] = name
                result.facts[f"audit.target.{first_guid}"] = target
                if first_guid == PROCESS_GUID or name.casefold() == "process creation":
                    process_inclusion = inclusion
                if first_guid == LOGON_GUID or name.casefold() == "logon":
                    logon_inclusion = inclusion
        except (ParseError, csv.Error, UnicodeDecodeError) as exc:
            result.warnings.append(
                ParseWarning(source.id, "malformed_csv", str(exc), None, "error")
            )
            return result

        def audit_state(inclusion: str | None) -> str:
            if inclusion is None:
                return "unknown"
            lowered = inclusion.casefold()
            if "no auditing" in lowered or not lowered:
                return "disabled"
            if "success" in lowered or "failure" in lowered:
                return "enabled"
            return "unknown"

        if usable == 0:
            result.warnings.append(
                ParseWarning(
                    source.id, "no_audit_rows", "audit policy has no usable rows", None, "warning"
                )
            )
        else:
            if process_inclusion is not None:
                result.facts["config.audit.process_creation"] = audit_state(process_inclusion)
                result.facts["config.audit.process_creation_detail"] = process_inclusion
            else:
                result.facts["config.audit.process_creation"] = "unknown"
            if logon_inclusion is not None:
                result.facts["config.audit.logon"] = audit_state(logon_inclusion)
            else:
                result.facts["config.audit.logon"] = "unknown"
        return result
