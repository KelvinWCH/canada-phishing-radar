from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    required_field,
)

CERTIFICATE_STREAM_MINUTES_TABLE: Final = TableDefinition(
    name="certificate_stream_minutes",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("minute_start", UTC_TIMESTAMP_TYPE),
            required_field("certificate_count", pa.int64()),
            required_field("candidate_certificate_count", pa.int64()),
        ]
    ),
    time_column="minute_start",
)


class _CertificateStreamMinuteRow(StoredRow):
    minute_start: UtcDatetime
    certificate_count: int
    candidate_certificate_count: int


class CertificateStreamMinuteCodec(RecordCodec[CertificateStreamMinute]):
    """Partitioned by ``minute_start``."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return CERTIFICATE_STREAM_MINUTES_TABLE

    @override
    def time_of(self, record: CertificateStreamMinute) -> datetime:
        return record.minute_start

    @override
    def encode(self, record: CertificateStreamMinute) -> Row:
        return {
            "minute_start": record.minute_start,
            "certificate_count": record.certificate_count,
            "candidate_certificate_count": record.candidate_certificate_count,
        }

    @override
    def decode(self, row: Mapping[str, object]) -> CertificateStreamMinute:
        stored = _CertificateStreamMinuteRow.model_validate(row)
        return CertificateStreamMinute(
            minute_start=stored.minute_start,
            certificate_count=stored.certificate_count,
            candidate_certificate_count=stored.candidate_certificate_count,
        )
