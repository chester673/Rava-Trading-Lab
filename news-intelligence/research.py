"""Point-in-time news research snapshots (implementation scaffold)."""
from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class NewsResearchQuery:
    instrument_id: str
    decision_time: datetime
    mode: str = "strict_point_in_time"


@dataclass(frozen=True)
class NewsResearchSnapshot:
    items: tuple[dict[str, Any], ...]
    availability_cutoff: str
    source_coverage: tuple[dict[str, Any], ...]
    limitations: tuple[str, ...]
    dataset_version: str


def build_research_snapshot(query, candidates, *, source_coverage=()):
    """Build an immutable, reproducible snapshot from preloaded read-only candidates."""
    return NewsResearchSnapshot(
        items=(),
        availability_cutoff=query.decision_time.isoformat(),
        source_coverage=tuple(source_coverage),
        limitations=(),
        dataset_version="",
    )
