from lacuna.model.events import SourceStats
from lacuna.model.ingest import IngestedBundle


def build_inventory(ingested: IngestedBundle) -> dict[str, SourceStats]:
    return {source_id: source.stats for source_id, source in sorted(ingested.sources.items())}
