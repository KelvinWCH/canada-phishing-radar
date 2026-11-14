from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.common.models.job_run import JobRun, JobState
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

JOB_RUNS_TABLE: Final = TableDefinition(
    name="job_runs",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("job_name", pa.string()),
            required_field("state", pa.string()),
            required_field("started_at", UTC_TIMESTAMP_TYPE),
            nullable_field("finished_at", UTC_TIMESTAMP_TYPE),
            nullable_field("item_count", pa.int64()),
            nullable_field("message", pa.string()),
        ]
    ),
    time_column="started_at",
)


class _JobRunRow(StoredRow):
    job_name: str
    state: str
    started_at: UtcDatetime
    finished_at: UtcDatetime | None
    item_count: int | None
    message: str | None


class JobRunCodec(RecordCodec[JobRun]):
    """Partitioned by ``started_at``; a run saved again when it finishes supersedes its ``running`` row."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return JOB_RUNS_TABLE

    @override
    def time_of(self, record: JobRun) -> datetime:
        return record.started_at

    @override
    def encode(self, record: JobRun) -> Row:
        return {
            "job_name": record.job_name,
            "state": record.state.value,
            "started_at": record.started_at,
            "finished_at": record.finished_at,
            "item_count": record.item_count,
            "message": record.message,
        }

    @override
    def decode(self, row: Mapping[str, object]) -> JobRun:
        stored = _JobRunRow.model_validate(row)
        return JobRun(
            job_name=stored.job_name,
            state=JobState(stored.state),
            started_at=stored.started_at,
            finished_at=stored.finished_at,
            item_count=stored.item_count,
            message=stored.message,
        )
