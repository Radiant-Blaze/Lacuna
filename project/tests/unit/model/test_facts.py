from datetime import UTC, datetime

import pytest

from lacuna.model.facts import merge_facts


def test_merge_facts_priority_conflict_and_missing_key() -> None:
    store = merge_facts(
        (
            ("host", 30, {"enabled": True, "timestamp": datetime(2026, 11, 30, tzinfo=UTC)}),
            ("audit", 20, {"enabled": False, "another": ("a", "b")}),
        )
    )
    assert store.get("enabled") is True
    assert store.get_fact("enabled").provenance == "source:host"
    assert store.get("another") == ("a", "b")
    assert store.get("missing") is None
    assert store.conflicts[0].kept.source_id == "host"
    assert store.conflicts[0].discarded.source_id == "audit"
    with pytest.raises(KeyError, match="required fact is missing"):
        store.require("missing")
    with pytest.raises(TypeError, match="unsupported fact value type"):
        merge_facts((("source", 1, {"bad": ["not", "a", "tuple"]}),))  # type: ignore[arg-type]


def test_merge_fact_ties_are_deterministic_by_source_id() -> None:
    store = merge_facts(
        (
            ("z-source", 10, {"setting": "z"}),
            ("a-source", 10, {"setting": "a"}),
        )
    )
    assert store.get("setting") == "a"
    assert store.conflicts[0].kept.source_id == "a-source"


def test_derived_fact_provenance_is_not_mistaken_for_a_source() -> None:
    fact = merge_facts((("derived:inventory", 100, {"count": 3}),)).require("count")
    assert fact.source_id is None
    assert fact.provenance == "derived:inventory"
