from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.candidates.models.candidate import parse_candidate_id
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import PageCodeRecord, parse_capture_id
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

PAGE_CODE_RECORDS_TABLE: Final = TableDefinition(
    name="page_code_records",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("candidate_id", pa.string()),
            required_field("capture_id", pa.string()),
            required_field("captured_at", UTC_TIMESTAMP_TYPE),
            nullable_field("signs", pa.list_(pa.string())),
            required_field("loaded_from_domain_names", pa.list_(pa.string())),
        ]
    ),
    time_column="captured_at",
)


class _PageCodeRecordRow(StoredRow):
    candidate_id: str
    capture_id: str
    captured_at: UtcDatetime
    signs: list[str] | None
    loaded_from_domain_names: list[str]


class PageCodeRecordCodec(RecordCodec[PageCodeRecord]):
    """Signs as a sorted list of their values (null when the HTML wasn't read), domain names as sorted ASCII.

    A record lives in its own table, beside ``page_records``, so captures stored before the sandbox read
    pages' code keep their files as they are. Partitioned by ``captured_at``.
    """

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return PAGE_CODE_RECORDS_TABLE

    @override
    def time_of(self, record: PageCodeRecord) -> datetime:
        return record.captured_at

    @override
    def encode(self, record: PageCodeRecord) -> Row:
        return {
            "candidate_id": record.candidate_id,
            "capture_id": record.capture_id,
            "captured_at": record.captured_at,
            "signs": None if record.signs is None else sorted(sign.value for sign in record.signs),
            "loaded_from_domain_names": sorted(name.value for name in record.loaded_from_domain_names),
        }

    @override
    def decode(self, row: Mapping[str, object]) -> PageCodeRecord:
        stored = _PageCodeRecordRow.model_validate(row)
        return PageCodeRecord(
            candidate_id=parse_candidate_id(stored.candidate_id),
            capture_id=parse_capture_id(stored.capture_id),
            captured_at=stored.captured_at,
            signs=None if stored.signs is None else frozenset(PageCodeSign(sign) for sign in stored.signs),
            loaded_from_domain_names=frozenset(DomainName(name) for name in stored.loaded_from_domain_names),
        )
