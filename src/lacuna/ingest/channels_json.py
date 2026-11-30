from pathlib import Path
from typing import Any

from lacuna.ingest._decode import ParseError, read_json
from lacuna.ingest.base import ParseContext, ParseResult
from lacuna.model.bundle import SourceRef
from lacuna.model.events import ParseWarning
from lacuna.util.time import parse_utc


def channel_slug(name: str) -> str:
    slug = "".join(char.lower() if char.isascii() and char.isalnum() else "_" for char in name)
    collapsed: list[str] = []
    previous_underscore = False
    for char in slug:
        if char == "_":
            if not previous_underscore:
                collapsed.append(char)
            previous_underscore = True
        else:
            collapsed.append(char)
            previous_underscore = False
    return "".join(collapsed).strip("_")


_ALIASES = {
    "Security": ("security", "security"),
    "System": ("system", "system"),
    "Microsoft-Windows-Sysmon/Operational": (
        "microsoft_windows_sysmon_operational",
        "sysmon_operational",
    ),
    "Microsoft-Windows-PowerShell/Operational": (
        "microsoft_windows_powershell_operational",
        "powershell_operational",
    ),
    "PowerShellCore/Operational": ("powershellcore_operational", "powershell_core_operational"),
}


class ChannelsJsonParser:
    kind = "channels_json"
    priority = 20

    def parse(self, source: SourceRef, path: Path, ctx: ParseContext) -> ParseResult:
        result = ParseResult()
        try:
            value = read_json(path, ctx.limits)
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
                    "channel JSON root must be an object",
                    None,
                    "error",
                )
            )
            return result
        if value.get("schema") != "lacuna.channels/1":
            result.warnings.append(
                ParseWarning(
                    source.id, "schema_mismatch", "expected lacuna.channels/1", None, "error"
                )
            )
            return result
        channels = value.get("channels")
        if not isinstance(channels, list):
            result.warnings.append(
                ParseWarning(
                    source.id, "schema_mismatch", "channels must be an array", None, "error"
                )
            )
            return result
        seen: set[str] = set()
        for index, channel in enumerate(channels):
            if not isinstance(channel, dict):
                result.warnings.append(
                    ParseWarning(
                        source.id,
                        "malformed_record",
                        f"channel {index} is not an object",
                        f"channel[{index}]",
                        "warning",
                    )
                )
                continue
            name = channel.get("log_name")
            if not isinstance(name, str) or not name:
                result.warnings.append(
                    ParseWarning(
                        source.id,
                        "malformed_record",
                        f"channel {index} has no log_name",
                        f"channel[{index}]",
                        "warning",
                    )
                )
                continue
            key = name.casefold()
            if key in seen:
                result.warnings.append(
                    ParseWarning(
                        source.id,
                        "duplicate_channel",
                        f"duplicate channel name: {name}",
                        f"channel[{index}]",
                        "warning",
                    )
                )
                continue
            seen.add(key)
            slug = channel_slug(name)
            prefix = f"config.channel.{slug}"
            enabled = channel.get("is_enabled")
            maximum = channel.get("maximum_size_bytes")
            count = channel.get("record_count")
            mode = channel.get("log_mode")
            last_raw = channel.get("last_write_utc")
            last: Any = None
            if last_raw is not None:
                if not isinstance(last_raw, str):
                    result.warnings.append(
                        ParseWarning(
                            source.id,
                            "malformed_record",
                            f"last_write_utc is not a string for {name}",
                            f"channel[{index}]",
                            "warning",
                        )
                    )
                else:
                    try:
                        last = parse_utc(last_raw)
                    except ValueError as exc:
                        result.warnings.append(
                            ParseWarning(
                                source.id,
                                "malformed_record",
                                str(exc),
                                f"channel[{index}]",
                                "warning",
                            )
                        )
            result.facts[f"{prefix}.enabled"] = (
                enabled if isinstance(enabled, bool) or enabled is None else None
            )
            result.facts[f"{prefix}.max_size_bytes"] = (
                maximum
                if isinstance(maximum, int) and not isinstance(maximum, bool) or maximum is None
                else None
            )
            result.facts[f"{prefix}.record_count"] = (
                count
                if isinstance(count, int) and not isinstance(count, bool) or count is None
                else None
            )
            result.facts[f"{prefix}.last_write_utc"] = last
            result.facts[f"{prefix}.log_mode"] = (
                mode if isinstance(mode, str) or mode is None else None
            )
            alias_entry = next(
                (
                    aliases
                    for known_name, aliases in _ALIASES.items()
                    if known_name.casefold() == name.casefold()
                ),
                None,
            )
            if alias_entry is not None:
                _, alias = alias_entry
                alias_prefix = f"config.channel.{alias}"
                result.facts[f"{alias_prefix}.enabled"] = result.facts[f"{prefix}.enabled"]
                result.facts[f"{alias_prefix}.max_size_bytes"] = result.facts[
                    f"{prefix}.max_size_bytes"
                ]
                result.facts[f"{alias_prefix}.record_count"] = result.facts[
                    f"{prefix}.record_count"
                ]
                result.facts[f"{alias_prefix}.last_write_utc"] = result.facts[
                    f"{prefix}.last_write_utc"
                ]
                result.facts[f"{alias_prefix}.log_mode"] = result.facts[f"{prefix}.log_mode"]
        return result
