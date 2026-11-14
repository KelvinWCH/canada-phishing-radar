from collections.abc import Mapping
from datetime import date, datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import RegistrationRecord
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    DATE_TYPE,
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

REGISTRATION_RECORDS_TABLE: Final = TableDefinition(
    name="registration_records",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("domain_name", pa.string()),
            nullable_field("registered_on", DATE_TYPE),
            nullable_field("registrar_name", pa.string()),
            required_field("checked_at", UTC_TIMESTAMP_TYPE),
        ]
    ),
    time_column="checked_at",
)


class _RegistrationRecordRow(StoredRow):
    domain_name: str
    registered_on: date | None
    registrar_name: str | None
    checked_at: UtcDatetime


class RegistrationRecordCodec(RecordCodec[RegistrationRecord]):
    """Keyed by the domain name as ASCII text; partitioned by ``checked_at``, when RDAP answered."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return REGISTRATION_RECORDS_TABLE

    @override
    def time_of(self, record: RegistrationRecord) -> datetime:
        return record.checked_at

    @override
    def encode(self, record: RegistrationRecord) -> Row:
        return {
            "domain_name": record.domain_name.value,
            "registered_on": record.registered_on,
            "registrar_name": record.registrar_name,
            "checked_at": record.checked_at,
        }

    @override
    def decode(self, row: Mapping[str, object]) -> RegistrationRecord:
        stored = _RegistrationRecordRow.model_validate(row)
        return RegistrationRecord(
            domain_name=DomainName(stored.domain_name),
            registered_on=stored.registered_on,
            registrar_name=stored.registrar_name,
            checked_at=stored.checked_at,
        )
