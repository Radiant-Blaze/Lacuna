from lacuna.errors import BundleError
from lacuna.ingest.base import Parser

PARSERS: dict[str, Parser] = {}


def register(parser: Parser) -> None:
    if parser.kind in PARSERS:
        raise BundleError(f"parser already registered for source kind: {parser.kind}")
    PARSERS[parser.kind] = parser


def get_parser(kind: str) -> Parser:
    try:
        return PARSERS[kind]
    except KeyError as exc:
        raise BundleError(f"no parser registered for source kind: {kind}") from exc
