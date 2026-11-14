from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.candidates.models.candidate import parse_candidate_id
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import PageVisitRecord, parse_capture_id
from phishing_radar.evidence.models.redirect_step import RedirectMethod, RedirectStep
from phishing_radar.evidence.models.site_builder import SiteBuilder
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

REDIRECT_STEP_TYPE: Final = pa.struct(
    [
        required_field("domain_name", pa.string()),
        required_field("method", pa.string()),
        nullable_field("http_status", pa.int64()),
    ]
)

PAGE_VISIT_RECORDS_TABLE: Final = TableDefinition(
    name="page_visit_records",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("candidate_id", pa.string()),
            required_field("capture_id", pa.string()),
            required_field("captured_at", UTC_TIMESTAMP_TYPE),
            nullable_field("redirect_steps", pa.list_(REDIRECT_STEP_TYPE)),
            nullable_field("site_builders", pa.list_(pa.string())),
        ]
    ),
    time_column="captured_at",
)


class _RedirectStepRow(StoredRow):
    domain_name: str
    method: str
    http_status: int | None


class _PageVisitRecordRow(StoredRow):
    candidate_id: str
    capture_id: str
    captured_at: UtcDatetime
    redirect_steps: list[_RedirectStepRow] | None
    site_builders: list[str] | None


class PageVisitRecordCodec(RecordCodec[PageVisitRecord]):
    """Redirect steps as structs in the order they happened, site builders as their sorted values."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return PAGE_VISIT_RECORDS_TABLE

    @override
    def time_of(self, record: PageVisitRecord) -> datetime:
        return record.captured_at

    @override
    def encode(self, record: PageVisitRecord) -> Row:
        return {
            "candidate_id": record.candidate_id,
            "capture_id": record.capture_id,
            "captured_at": record.captured_at,
            "redirect_steps": None
            if record.redirect_steps is None
            else [
                {
                    "domain_name": step.domain_name.value,
                    "method": step.method.value,
                    "http_status": step.http_status,
                }
                for step in record.redirect_steps
            ],
            "site_builders": None
            if record.site_builders is None
            else sorted(builder.value for builder in record.site_builders),
        }

    @override
    def decode(self, row: Mapping[str, object]) -> PageVisitRecord:
        stored = _PageVisitRecordRow.model_validate(row)
        return PageVisitRecord(
            candidate_id=parse_candidate_id(stored.candidate_id),
            capture_id=parse_capture_id(stored.capture_id),
            captured_at=stored.captured_at,
            redirect_steps=None
            if stored.redirect_steps is None
            else tuple(
                RedirectStep(
                    domain_name=DomainName(step.domain_name),
                    method=RedirectMethod(step.method),
                    http_status=step.http_status,
                )
                for step in stored.redirect_steps
            ),
            site_builders=None
            if stored.site_builders is None
            else frozenset(SiteBuilder(builder) for builder in stored.site_builders),
        )
