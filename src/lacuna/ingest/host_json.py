from pathlib import Path
from typing import Any

from lacuna.ingest._decode import ParseError, read_json
from lacuna.ingest.base import ParseContext, ParseResult
from lacuna.model.bundle import SourceRef
from lacuna.model.events import ParseWarning


class HostJsonParser:
    kind = "host_json"
    priority = 30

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
                    source.id, "schema_mismatch", "host JSON root must be an object", None, "error"
                )
            )
            return result
        if value.get("schema") != "lacuna.host/1":
            result.warnings.append(
                ParseWarning(source.id, "schema_mismatch", "expected lacuna.host/1", None, "error")
            )
            return result

        elevated = value.get("elevated")
        result.facts["config.host.elevated"] = (
            elevated if isinstance(elevated, bool) or elevated is None else None
        )
        host = value.get("host")
        if not isinstance(host, dict):
            host = {}
        for key in ("name", "os_name", "os_version", "build", "architecture", "timezone"):
            item = host.get(key)
            result.facts[f"config.host.{key}"] = (
                item if isinstance(item, str) or item is None else None
            )

        services = value.get("services")
        if services is None:
            sysmon_state = "unknown"
        elif isinstance(services, list):
            matches: list[dict[str, Any]] = []
            for service in services:
                if (
                    isinstance(service, dict)
                    and isinstance(service.get("name"), str)
                    and service["name"].casefold().startswith("sysmon")
                ):
                    matches.append(service)
            if not matches:
                sysmon_state = "absent"
            elif any(str(item.get("state", "")).casefold() == "running" for item in matches):
                sysmon_state = "running"
            else:
                sysmon_state = "stopped"
        else:
            sysmon_state = "unknown"
        result.facts["config.sysmon.service_state"] = sysmon_state

        defender = value.get("defender")
        realtime: Any = None
        if isinstance(defender, dict):
            realtime = defender.get("real_time_protection_enabled")
        result.facts["config.defender.realtime_enabled"] = (
            realtime if isinstance(realtime, bool) or realtime is None else None
        )

        powershell = value.get("powershell")
        if not isinstance(powershell, dict):
            powershell = {}
        for family, prefix in (("winps", "winps"), ("core", "core")):
            section = powershell.get(family)
            if not isinstance(section, dict):
                section = {}
            for field, fact in (
                ("script_block_logging", "script_block_logging"),
                ("module_logging", "module_logging"),
                ("transcription", "transcription"),
            ):
                item = section.get(field)
                result.facts[f"config.powershell.{prefix}_{fact}"] = (
                    item if isinstance(item, bool) or item is None else None
                )

        artifacts = value.get("artifacts")
        if not isinstance(artifacts, dict):
            artifacts = {}
        for name in ("prefetch", "amcache", "srum", "usn"):
            section = artifacts.get(name)
            if isinstance(section, dict):
                if name == "prefetch":
                    present = section.get("present")
                    count = section.get("file_count")
                    result.facts["config.artifacts.prefetch_present"] = (
                        present if isinstance(present, bool) or present is None else None
                    )
                    result.facts["config.artifacts.prefetch_count"] = (
                        count
                        if isinstance(count, int) and not isinstance(count, bool) or count is None
                        else None
                    )
                else:
                    present = section.get("present")
                    result.facts[f"config.artifacts.{name}_present"] = (
                        present if isinstance(present, bool) or present is None else None
                    )
            else:
                if name == "prefetch":
                    result.facts["config.artifacts.prefetch_present"] = None
                    result.facts["config.artifacts.prefetch_count"] = None
                else:
                    result.facts[f"config.artifacts.{name}_present"] = None
        return result
