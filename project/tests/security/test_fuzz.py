from contextlib import suppress
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

from hypothesis import given, settings
from hypothesis import strategies as st

from lacuna.errors import BundleError
from lacuna.security.limits import Limits
from lacuna.security.safe_xml import iterparse


@settings(max_examples=50, deadline=1000)
@given(st.binary(max_size=512))
def test_random_xml_bytes_never_escape_parser_boundary(payload: bytes) -> None:
    with suppress(BundleError):
        list(iterparse(BytesIO(payload), limits=Limits(source_bytes=1024)))


@settings(max_examples=50, deadline=1000)
@given(st.binary(max_size=512))
def test_random_jsonl_bytes_degrade_to_parse_warnings(payload: bytes) -> None:
    from lacuna.ingest._decode import ParseError, read_jsonl

    with TemporaryDirectory() as directory:
        source = Path(directory) / "random.jsonl"
        source.write_bytes(payload)
        with suppress(ParseError):
            list(read_jsonl(source, Limits(source_bytes=1024, line_chars=512)))
