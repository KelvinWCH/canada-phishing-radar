from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

REPORTED_URLS_TABLE: Final = TableDefinition(
    name="reported_urls",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("url", pa.string()),
            required_field("source", pa.string()),
            required_field("seen_at", UTC_TIMESTAMP_TYPE),
            nullable_field("reported_at", UTC_TIMESTAMP_TYPE),
            nullable_field("target_text", pa.string()),
        ]
    ),
    time_column="seen_at",
)


class _ReportedUrlRow(StoredRow):
    url: str
    source: str
    seen_at: UtcDatetime
    reported_at: UtcDatetime | None
    target_text: str | None


class ReportedUrlCodec(RecordCodec[ReportedUrl]):
    """The URL as text, parsed again on the way back; partitioned by ``seen_at``, when we fetched the feed."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return REPORTED_URLS_TABLE

    @override
    def time_of(self, record: ReportedUrl) -> datetime:
        return record.seen_at

    @override
    def encode(self, record: ReportedUrl) -> Row:
        return {
            "url": str(record.url),
            "source": record.source.value,
            "seen_at": record.seen_at,
            "reported_at": record.reported_at,
            "target_text": record.target_text,
        }

    @override
    def decode(self, row: Mapping[str, object]) -> ReportedUrl:
        stored = _ReportedUrlRow.model_validate(row)
        return ReportedUrl(
            url=Url.parse(stored.url),
            source=SightingSource(stored.source),
            seen_at=stored.seen_at,
            reported_at=stored.reported_at,
            target_text=stored.target_text,
        )
