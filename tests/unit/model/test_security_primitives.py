from io import BytesIO

import pytest

from lacuna.errors import BundleError
from lacuna.security.limits import Limits
from lacuna.security.safe_xml import iterparse
from lacuna.security.text import excerpt, strip_ansi, strip_control, truncate


def test_safe_xml_iterparse_accepts_plain_xml_and_enforces_depth() -> None:
    elements = list(iterparse(BytesIO(b"<Events><Event /></Events>")))
    assert [event for event, _ in elements] == ["start", "start", "end", "end"]
    with pytest.raises(BundleError, match="nesting exceeds"):
        list(
            iterparse(
                BytesIO(b"<Events><Event /></Events>"),
                limits=Limits(xml_nesting=1),
            )
        )


def test_safe_xml_rejects_doctype_and_entities() -> None:
    hostile = b'<!DOCTYPE x [<!ENTITY e "blocked">]><Events>&e;</Events>'
    with pytest.raises(BundleError, match="unsafe or malformed XML"):
        list(iterparse(BytesIO(hostile)))


def test_text_primitives_remove_terminal_controls_and_bound_excerpts() -> None:
    value = "safe\x1b[2J\x00text"
    assert strip_ansi(value) == "safe\x00text"
    assert strip_control(value) == "safe[2Jtext"
    assert excerpt(value, 7) == "safete…"
    assert truncate("abcdef", 3) == "ab…"
