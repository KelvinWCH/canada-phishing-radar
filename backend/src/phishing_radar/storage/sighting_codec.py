from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

SIGHTINGS_TABLE: Final = TableDefinition(
    name="sightings",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("domain_name", pa.string()),
            required_field("source", pa.string()),
            required_field("seen_at", UTC_TIMESTAMP_TYPE),
            nullable_field("url", pa.string()),
        ]
    ),
    time_column="seen_at",
)


class _SightingRow(StoredRow):
    domain_name: str
    source: str
    seen_at: UtcDatetime
    url: str | None


class SightingCodec(RecordCodec[Sighting]):
    """The domain name as ASCII text, the source as its value and the URL as text; by ``seen_at``."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return SIGHTINGS_TABLE

    @override
    def time_of(self, record: Sighting) -> datetime:
        return record.seen_at

    @override
    def encode(self, record: Sighting) -> Row:
        return {
            "domain_name": record.domain_name.value,
            "source": record.source.value,
            "seen_at": record.seen_at,
            "url": None if record.url is None else str(record.url),
        }

    @override
    def decode(self, row: Mapping[str, object]) -> Sighting:
        stored = _SightingRow.model_validate(row)
        return Sighting(
            domain_name=DomainName(stored.domain_name),
            source=SightingSource(stored.source),
            seen_at=stored.seen_at,
            url=None if stored.url is None else Url.parse(stored.url),
        )
