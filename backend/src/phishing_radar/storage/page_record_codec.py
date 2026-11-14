from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import parse_candidate_id
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import PageRecord, VisualBrandMatch, parse_capture_id
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

VISUAL_BRAND_MATCH_TYPE: Final = pa.struct(
    [
        required_field("brand_id", pa.string()),
        required_field("similarity_ratio", pa.float64()),
    ]
)

PAGE_RECORDS_TABLE: Final = TableDefinition(
    name="page_records",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("candidate_id", pa.string()),
            required_field("captured_at", UTC_TIMESTAMP_TYPE),
            nullable_field("title", pa.string()),
            nullable_field("final_url", pa.string()),
            nullable_field("has_login_form", pa.bool_()),
            required_field("form_action_domain_names", pa.list_(pa.string())),
            nullable_field("html_sha256", pa.string()),
            nullable_field("perceptual_hash", pa.string()),
            nullable_field("capture_id", pa.string()),
            nullable_field("urlscan_result_url", pa.string()),
            nullable_field("visual_brand_match", VISUAL_BRAND_MATCH_TYPE),
        ]
    ),
    time_column="captured_at",
)


class _VisualBrandMatchRow(StoredRow):
    brand_id: str
    similarity_ratio: float


class _PageRecordRow(StoredRow):
    candidate_id: str
    captured_at: UtcDatetime
    title: str | None
    final_url: str | None
    has_login_form: bool | None
    form_action_domain_names: list[str]
    html_sha256: str | None
    perceptual_hash: str | None
    capture_id: str | None
    urlscan_result_url: str | None
    visual_brand_match: _VisualBrandMatchRow | None


class PageRecordCodec(RecordCodec[PageRecord]):
    """URLs as text, form targets as a sorted list of ASCII names, the visual match as a struct."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return PAGE_RECORDS_TABLE

    @override
    def time_of(self, record: PageRecord) -> datetime:
        return record.captured_at

    @override
    def encode(self, record: PageRecord) -> Row:
        visual_match = record.visual_brand_match
        return {
            "candidate_id": record.candidate_id,
            "captured_at": record.captured_at,
            "title": record.title,
            "final_url": None if record.final_url is None else str(record.final_url),
            "has_login_form": record.has_login_form,
            "form_action_domain_names": sorted(name.value for name in record.form_action_domain_names),
            "html_sha256": record.html_sha256,
            "perceptual_hash": record.perceptual_hash,
            "capture_id": record.capture_id,
            "urlscan_result_url": None
            if record.urlscan_result_url is None
            else str(record.urlscan_result_url),
            "visual_brand_match": None
            if visual_match is None
            else {"brand_id": visual_match.brand_id, "similarity_ratio": visual_match.similarity_ratio},
        }

    @override
    def decode(self, row: Mapping[str, object]) -> PageRecord:
        stored = _PageRecordRow.model_validate(row)
        visual_match = stored.visual_brand_match
        return PageRecord(
            candidate_id=parse_candidate_id(stored.candidate_id),
            captured_at=stored.captured_at,
            title=stored.title,
            final_url=None if stored.final_url is None else Url.parse(stored.final_url),
            has_login_form=stored.has_login_form,
            form_action_domain_names=frozenset(DomainName(name) for name in stored.form_action_domain_names),
            html_sha256=stored.html_sha256,
            perceptual_hash=stored.perceptual_hash,
            capture_id=None if stored.capture_id is None else parse_capture_id(stored.capture_id),
            urlscan_result_url=None
            if stored.urlscan_result_url is None
            else Url.parse(stored.urlscan_result_url),
            visual_brand_match=None
            if visual_match is None
            else VisualBrandMatch(
                brand_id=BrandId(visual_match.brand_id), similarity_ratio=visual_match.similarity_ratio
            ),
        )
