from io import BytesIO
from pathlib import Path

import pytest

from lacuna.errors import BundleError
from lacuna.security.limits import Limits
from lacuna.security.safe_xml import iterparse


def test_dtd_external_entity_is_rejected_without_disclosing_canary(tmp_path: Path) -> None:
    canary = tmp_path / "synthetic-canary.txt"
    canary.write_text("LACUNA-XXE-CANARY", encoding="utf-8")
    payload = (
        f'<!DOCTYPE Events [<!ENTITY xxe SYSTEM "{canary.as_uri()}">]><Events>&xxe;</Events>'
    ).encode()

    with pytest.raises(BundleError, match="unsafe or malformed XML") as error:
        list(iterparse(BytesIO(payload)))

    assert "LACUNA-XXE-CANARY" not in str(error.value)
    assert canary.read_text(encoding="utf-8") == "LACUNA-XXE-CANARY"


def test_billion_laughs_is_rejected() -> None:
    bomb = b"""<!DOCTYPE lolz [
      <!ENTITY lol "lol"><!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
      <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
      <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
    ]><Events>&lol3;</Events>"""
    with pytest.raises(BundleError, match="unsafe or malformed XML"):
        list(iterparse(BytesIO(bomb)))


def test_deep_xml_is_rejected_at_configured_limit() -> None:
    nested = ("<Events>" + "<x>" * 129 + "</x>" * 129 + "</Events>").encode()
    with pytest.raises(BundleError, match="nesting exceeds limit"):
        list(iterparse(BytesIO(nested), limits=Limits(xml_nesting=128)))
