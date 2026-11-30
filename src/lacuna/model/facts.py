from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import TypeAlias

FactValue: TypeAlias = bool | int | float | str | datetime | tuple[str, ...] | None


@dataclass(frozen=True, slots=True)
class Fact:
    key: str
    value: FactValue
    source_id: str | None
    provenance: str
    priority: int


@dataclass(frozen=True, slots=True)
class FactConflict:
    key: str
    kept: Fact
    discarded: Fact


def _validate_value(value: object) -> None:
    if value is None or isinstance(value, (bool, int, float, str, datetime)):
        return
    if isinstance(value, tuple) and all(isinstance(item, str) for item in value):
        return
    raise TypeError(f"unsupported fact value type: {type(value).__name__}")


@dataclass(frozen=True, slots=True, init=False)
class FactStore:
    _facts: Mapping[str, Fact]
    _conflicts: tuple[FactConflict, ...]

    def __init__(
        self, facts: Mapping[str, Fact], conflicts: tuple[FactConflict, ...] = ()
    ) -> None:
        object.__setattr__(self, "_facts", MappingProxyType(dict(facts)))
        object.__setattr__(self, "_conflicts", tuple(conflicts))

    def get(self, key: str) -> FactValue | None:
        fact = self._facts.get(key)
        return None if fact is None else fact.value

    def get_fact(self, key: str) -> Fact | None:
        return self._facts.get(key)

    def require(self, key: str) -> Fact:
        try:
            return self._facts[key]
        except KeyError as exc:
            raise KeyError(f"required fact is missing: {key}") from exc

    def as_dict(self) -> Mapping[str, FactValue]:
        return MappingProxyType({key: fact.value for key, fact in self._facts.items()})

    @property
    def conflicts(self) -> tuple[FactConflict, ...]:
        return self._conflicts


def merge_facts(
    items: tuple[tuple[str, int, Mapping[str, FactValue]], ...],
) -> FactStore:
    merged: dict[str, Fact] = {}
    conflicts: list[FactConflict] = []
    for source_id, priority, values in sorted(items, key=lambda item: item[0]):
        provenance = source_id if source_id.startswith("derived:") else f"source:{source_id}"
        for key in sorted(values):
            value = values[key]
            _validate_value(value)
            fact_source_id = None if source_id.startswith("derived:") else source_id
            incoming = Fact(key, value, fact_source_id, provenance, priority)
            current = merged.get(key)
            if current is None:
                merged[key] = incoming
                continue
            if current.value == incoming.value:
                continue
            if incoming.priority > current.priority:
                conflicts.append(FactConflict(key, incoming, current))
                merged[key] = incoming
            else:
                conflicts.append(FactConflict(key, current, incoming))
    conflicts.sort(
        key=lambda item: (
            item.key,
            item.kept.source_id or "",
            item.discarded.source_id or "",
        )
    )
    return FactStore(merged, tuple(conflicts))
