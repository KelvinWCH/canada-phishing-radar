from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.common.models.job_run import SourceFetch, SourceState
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

SOURCE_FETCHES_TABLE: Final = TableDefinition(
    name="source_fetches",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("source_id", pa.string()),
            required_field("state", pa.string()),
            required_field("fetched_at", UTC_TIMESTAMP_TYPE),
            required_field("item_count", pa.int64()),
            required_field("skipped_line_count", pa.int64()),
            nullable_field("message", pa.string()),
        ]
    ),
    time_column="fetched_at",
)


class _SourceFetchRow(StoredRow):
    source_id: str
    state: str
    fetched_at: UtcDatetime
    item_count: int
    skipped_line_count: int
    message: str | None


class SourceFetchCodec(RecordCodec[SourceFetch]):
    """The state as its value; partitioned by ``fetched_at``."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return SOURCE_FETCHES_TABLE

    @override
    def time_of(self, record: SourceFetch) -> datetime:
        return record.fetched_at

    @override
    def encode(self, record: SourceFetch) -> Row:
        return {
            "source_id": record.source_id,
            "state": record.state.value,
            "fetched_at": record.fetched_at,
            "item_count": record.item_count,
            "skipped_line_count": record.skipped_line_count,
            "message": record.message,
        }

    @override
    def decode(self, row: Mapping[str, object]) -> SourceFetch:
        stored = _SourceFetchRow.model_validate(row)
        return SourceFetch(
            source_id=stored.source_id,
            state=SourceState(stored.state),
            fetched_at=stored.fetched_at,
            item_count=stored.item_count,
            skipped_line_count=stored.skipped_line_count,
            message=stored.message,
        )
