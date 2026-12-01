from pathlib import Path

from lacuna.ingest._decode import ParseError, decode_text, read_source_bytes
from lacuna.ingest._names import channel_slug
from lacuna.ingest.base import ParseContext, ParseResult
from lacuna.model.bundle import SourceRef
from lacuna.model.events import ParseWarning

POWERSHELL_POLICIES = {
    (
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
        r"\ScriptBlockLogging",
        "EnableScriptBlockLogging",
    ): "config.powershell.winps_script_block_logging",
    (
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
        r"\ModuleLogging",
        "EnableModuleLogging",
    ): "config.powershell.winps_module_logging",
    (
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
        r"\Transcription",
        "EnableTranscripting",
    ): "config.powershell.winps_transcription",
    (
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PowerShellCore"
        r"\ScriptBlockLogging",
        "EnableScriptBlockLogging",
    ): "config.powershell.core_script_block_logging",
    (
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PowerShellCore"
        r"\ModuleLogging",
        "EnableModuleLogging",
    ): "config.powershell.core_module_logging",
    (
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PowerShellCore"
        r"\Transcription",
        "EnableTranscripting",
    ): "config.powershell.core_transcription",
}


class RegTextParser:
    kind = "reg_text"
    priority = 20

    def parse(self, source: SourceRef, path: Path, ctx: ParseContext) -> ParseResult:
        result = ParseResult()
        try:
            data = read_source_bytes(path, ctx.limits, source=source)
            text = decode_text(data, kind="reg")
        except ParseError as exc:
            result.warnings.append(
                ParseWarning(source.id, "malformed_reg", str(exc), None, "error")
            )
            return result

        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        key: str | None = None
        pending_line: str | None = None
        for line_number, line in enumerate(lines, start=1):
            if pending_line is not None:
                pending_line += line.rstrip()
                if pending_line.endswith("\\"):
                    pending_line = pending_line[:-1]
                    continue
                line = pending_line
                pending_line = None
            if len(line) > ctx.limits.line_chars:
                result.warnings.append(
                    ParseWarning(
                        source.id,
                        "line_limit",
                        f"REG line {line_number} exceeds limit",
                        f"reg:{line_number}",
                        "warning",
                    )
                )
                continue
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("[") and stripped.endswith("]"):
                key = stripped[1:-1]
                continue
            if "=" not in stripped or key is None:
                continue
            name_part, value = stripped.split("=", 1)
            name = name_part.strip().strip('"')
            if value.rstrip().endswith("\\"):
                pending_line = stripped[:-1]
                continue
            key_upper = key.upper()
            policy_match = next(
                (
                    fact
                    for (policy_key, policy_value), fact in POWERSHELL_POLICIES.items()
                    if key_upper == policy_key.upper()
                    and name.casefold() == policy_value.casefold()
                ),
                None,
            )
            if policy_match is not None:
                parsed = self._parse_value(value, "dword")
                if parsed is None:
                    if value.strip():
                        result.warnings.append(
                            ParseWarning(
                                source.id,
                                "unknown_value",
                                f"unsupported value for {name}",
                                f"reg:{line_number}",
                                "info",
                            )
                        )
                else:
                    result.facts[policy_match] = parsed
                continue

            channel_prefix = (
                "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows"
                "\\CurrentVersion\\WINEVT\\Channels\\"
            )
            eventlog_prefix = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\"
            channel_name: str | None = None
            if key_upper.startswith(channel_prefix.upper()):
                channel_name = key[len(channel_prefix) :]
                if name.casefold() not in {"enabled", "maxsize"}:
                    continue
            elif key_upper.startswith(eventlog_prefix.upper()):
                channel_name = key[len(eventlog_prefix) :]
                if name.casefold() != "enabled":
                    continue
            else:
                continue
            slug = channel_slug(channel_name)
            if name.casefold() == "enabled":
                parsed = self._parse_value(value, "dword")
                if parsed is None:
                    if value.strip().casefold().startswith(("dword:", "qword:", "hex:", '"')):
                        result.warnings.append(
                            ParseWarning(
                                source.id,
                                "unknown_value",
                                f"unsupported Enabled value for {channel_name}",
                                f"reg:{line_number}",
                                "info",
                            )
                        )
                else:
                    result.facts[f"config.channel.{slug}.enabled"] = parsed
            elif name.casefold() == "maxsize":
                parsed = self._parse_dword(value)
                if parsed is not None:
                    result.facts[f"config.channel.{slug}.max_size_bytes"] = parsed
        return result

    @staticmethod
    def _parse_value(value: str, kind: str) -> bool | int | None:
        del kind
        stripped = value.strip()
        lowered = stripped.casefold()
        if lowered.startswith("dword:"):
            try:
                number = int(stripped.split(":", 1)[1].strip(), 16)
                return bool(number) if number in (0, 1) else None
            except ValueError:
                return None
        if lowered.startswith("qword:"):
            try:
                return int(stripped.split(":", 1)[1].strip(), 16)
            except ValueError:
                return None
        if stripped.startswith('"') and stripped.endswith('"'):
            return None
        if lowered.startswith("hex:"):
            return None
        return None

    @staticmethod
    def _parse_dword(value: str) -> int | None:
        stripped = value.strip()
        if not stripped.casefold().startswith("dword:"):
            return None
        try:
            return int(stripped.split(":", 1)[1].strip(), 16)
        except ValueError:
            return None
