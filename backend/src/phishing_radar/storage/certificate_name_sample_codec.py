from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.certificates.models.certificate_name_sample import CertificateNameSample
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    required_field,
)

CERTIFICATE_NAME_SAMPLES_TABLE: Final = TableDefinition(
    name="certificate_name_samples",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("domain_name", pa.string()),
            required_field("registrable_domain_name", pa.string()),
            required_field("seen_at", UTC_TIMESTAMP_TYPE),
        ]
    ),
    time_column="seen_at",
)


class _CertificateNameSampleRow(StoredRow):
    domain_name: str
    registrable_domain_name: str
    seen_at: UtcDatetime


class CertificateNameSampleCodec(RecordCodec[CertificateNameSample]):
    """Both names as ASCII text; by ``seen_at``."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return CERTIFICATE_NAME_SAMPLES_TABLE

    @override
    def time_of(self, record: CertificateNameSample) -> datetime:
        return record.seen_at

    @override
    def encode(self, record: CertificateNameSample) -> Row:
        return {
            "domain_name": record.domain_name.value,
            "registrable_domain_name": record.registrable_domain_name.value,
            "seen_at": record.seen_at,
        }

    @override
    def decode(self, row: Mapping[str, object]) -> CertificateNameSample:
        stored = _CertificateNameSampleRow.model_validate(row)
        return CertificateNameSample(
            domain_name=DomainName(stored.domain_name),
            registrable_domain_name=DomainName(stored.registrable_domain_name),
            seen_at=stored.seen_at,
        )
