import ipaddress
from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.candidates.models.candidate import parse_candidate_id
from phishing_radar.evidence.models.evidence import HostingRecord
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

HOSTING_RECORDS_TABLE: Final = TableDefinition(
    name="hosting_records",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("candidate_id", pa.string()),
            nullable_field("ip", pa.string()),
            nullable_field("asn", pa.int64()),
            nullable_field("asn_name", pa.string()),
            nullable_field("country_code", pa.string()),
            required_field("checked_at", UTC_TIMESTAMP_TYPE),
        ]
    ),
    time_column="checked_at",
)


class _HostingRecordRow(StoredRow):
    candidate_id: str
    ip: str | None
    asn: int | None
    asn_name: str | None
    country_code: str | None
    checked_at: UtcDatetime


class HostingRecordCodec(RecordCodec[HostingRecord]):
    """The IP address as text (IPv4 or IPv6), parsed again on the way back; partitioned by ``checked_at``."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return HOSTING_RECORDS_TABLE

    @override
    def time_of(self, record: HostingRecord) -> datetime:
        return record.checked_at

    @override
    def encode(self, record: HostingRecord) -> Row:
        return {
            "candidate_id": record.candidate_id,
            "ip": None if record.ip is None else str(record.ip),
            "asn": record.asn,
            "asn_name": record.asn_name,
            "country_code": record.country_code,
            "checked_at": record.checked_at,
        }

    @override
    def decode(self, row: Mapping[str, object]) -> HostingRecord:
        stored = _HostingRecordRow.model_validate(row)
        return HostingRecord(
            candidate_id=parse_candidate_id(stored.candidate_id),
            ip=None if stored.ip is None else ipaddress.ip_address(stored.ip),
            asn=stored.asn,
            asn_name=stored.asn_name,
            country_code=stored.country_code,
            checked_at=stored.checked_at,
        )
