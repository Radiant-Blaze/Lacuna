from lacuna.errors import BundleError
from lacuna.ingest.auditpol_csv import AuditpolCsvParser
from lacuna.ingest.base import Parser
from lacuna.ingest.channels_json import ChannelsJsonParser
from lacuna.ingest.evtx_xml import EvtxXmlParser
from lacuna.ingest.file_listing_json import FileListingJsonParser
from lacuna.ingest.host_json import HostJsonParser
from lacuna.ingest.jsonl_events import JsonlEventsParser
from lacuna.ingest.reg_text import RegTextParser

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


for _parser in (
    EvtxXmlParser(),
    AuditpolCsvParser(),
    ChannelsJsonParser(),
    HostJsonParser(),
    FileListingJsonParser(),
    RegTextParser(),
    JsonlEventsParser(),
):
    register(_parser)
