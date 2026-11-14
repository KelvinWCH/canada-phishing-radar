from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

CERTIFICATES_TABLE: Final = TableDefinition(
    name="certificates",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("fingerprint", pa.string()),
            required_field("domain_names", pa.list_(pa.string())),
            nullable_field("issuer_name", pa.string()),
            nullable_field("not_before", UTC_TIMESTAMP_TYPE),
            nullable_field("not_after", UTC_TIMESTAMP_TYPE),
            required_field("seen_at", UTC_TIMESTAMP_TYPE),
            nullable_field("log_name", pa.string()),
        ]
    ),
    time_column="seen_at",
)


class _CertificateRow(StoredRow):
    fingerprint: str
    domain_names: list[str]
    issuer_name: str | None
    not_before: UtcDatetime | None
    not_after: UtcDatetime | None
    seen_at: UtcDatetime
    log_name: str | None


class CertificateCodec(RecordCodec[Certificate]):
    """The covered names as a sorted list of ASCII names; partitioned by ``seen_at``."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return CERTIFICATES_TABLE

    @override
    def time_of(self, record: Certificate) -> datetime:
        return record.seen_at

    @override
    def encode(self, record: Certificate) -> Row:
        return {
            "fingerprint": record.fingerprint,
            "domain_names": sorted(domain_name.value for domain_name in record.domain_names),
            "issuer_name": record.issuer_name,
            "not_before": record.not_before,
            "not_after": record.not_after,
            "seen_at": record.seen_at,
            "log_name": record.log_name,
        }

    @override
    def decode(self, row: Mapping[str, object]) -> Certificate:
        stored = _CertificateRow.model_validate(row)
        return Certificate(
            fingerprint=stored.fingerprint,
            domain_names=frozenset(DomainName(name) for name in stored.domain_names),
            issuer_name=stored.issuer_name,
            not_before=stored.not_before,
            not_after=stored.not_after,
            seen_at=stored.seen_at,
            log_name=stored.log_name,
        )
