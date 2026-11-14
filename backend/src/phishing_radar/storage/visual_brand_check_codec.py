from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.brand_matching.models.resemblance_map import ResemblanceMap
from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.brand_matching.models.visual_closeness import (
    BrandCloseness,
    DefaultPageCloseness,
    VisualCloseness,
)
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import parse_candidate_id
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind
from phishing_radar.evidence.models.evidence import parse_capture_id
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

BRAND_CLOSENESS_TYPE: Final = pa.struct(
    [
        required_field("brand_id", pa.string()),
        required_field("reference_source", pa.string()),
        required_field("similarity_ratio", pa.float64()),
    ]
)

MATCH_THRESHOLDS_TYPE: Final = pa.struct(
    [
        required_field("min_similarity", pa.float64()),
        required_field("min_margin_over_unbranded", pa.float64()),
        required_field("min_margin_over_next_brand", pa.float64()),
        nullable_field("min_default_page_similarity", pa.float64()),
    ]
)

DEFAULT_PAGE_CLOSENESS_TYPE: Final = pa.struct(
    [
        required_field("source", pa.string()),
        required_field("kind", pa.string()),
        nullable_field("product_name", pa.string()),
        required_field("similarity_ratio", pa.float64()),
    ]
)

VISUAL_CLOSENESS_TYPE: Final = pa.struct(
    [
        required_field("brands", pa.list_(BRAND_CLOSENESS_TYPE)),
        nullable_field("unbranded_similarity_ratio", pa.float64()),
        nullable_field("unbranded_source", pa.string()),
        required_field("thresholds", MATCH_THRESHOLDS_TYPE),
        nullable_field("default_page", DEFAULT_PAGE_CLOSENESS_TYPE),
    ]
)

RESEMBLANCE_MAP_TYPE: Final = pa.struct(
    [
        required_field("brand_id", pa.string()),
        required_field("reference_source", pa.string()),
        required_field("column_count", pa.int64()),
        required_field("row_count", pa.int64()),
        required_field("similarity_drops", pa.list_(pa.float64())),
    ]
)

VISUAL_BRAND_CHECKS_TABLE: Final = TableDefinition(
    name="visual_brand_checks",
    schema_version=3,
    schema=pa.schema(
        [
            required_field("capture_id", pa.string()),
            required_field("candidate_id", pa.string()),
            required_field("checked_at", UTC_TIMESTAMP_TYPE),
            required_field("matcher_version", pa.string()),
            required_field("closeness", VISUAL_CLOSENESS_TYPE),
            nullable_field("resemblance_map", RESEMBLANCE_MAP_TYPE),
        ]
    ),
    time_column="checked_at",
)


class _BrandClosenessRow(StoredRow):
    brand_id: str
    reference_source: str
    similarity_ratio: float


class _MatchThresholdsRow(StoredRow):
    min_similarity: float
    min_margin_over_unbranded: float
    min_margin_over_next_brand: float
    min_default_page_similarity: float | None


class _DefaultPageClosenessRow(StoredRow):
    source: str
    kind: str
    product_name: str | None
    similarity_ratio: float


class _VisualClosenessRow(StoredRow):
    brands: list[_BrandClosenessRow]
    unbranded_similarity_ratio: float | None
    unbranded_source: str | None
    thresholds: _MatchThresholdsRow
    default_page: _DefaultPageClosenessRow | None


class _ResemblanceMapRow(StoredRow):
    brand_id: str
    reference_source: str
    column_count: int
    row_count: int
    similarity_drops: list[float]


class _VisualBrandCheckRow(StoredRow):
    capture_id: str
    candidate_id: str
    checked_at: UtcDatetime
    matcher_version: str
    closeness: _VisualClosenessRow
    resemblance_map: _ResemblanceMapRow | None


class VisualBrandCheckCodec(RecordCodec[VisualBrandCheck]):
    """The closeness as a struct holding every brand, closest first; the map as a struct or null."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return VISUAL_BRAND_CHECKS_TABLE

    @override
    def time_of(self, record: VisualBrandCheck) -> datetime:
        return record.checked_at

    @override
    def encode(self, record: VisualBrandCheck) -> Row:
        closeness = record.closeness
        thresholds = closeness.thresholds
        default_page = closeness.default_page
        resemblance_map = record.resemblance_map
        return {
            "capture_id": record.capture_id,
            "candidate_id": record.candidate_id,
            "checked_at": record.checked_at,
            "matcher_version": record.matcher_version,
            "closeness": {
                "brands": [
                    {
                        "brand_id": brand.brand_id,
                        "reference_source": brand.reference_source,
                        "similarity_ratio": brand.similarity_ratio,
                    }
                    for brand in closeness.brands
                ],
                "unbranded_similarity_ratio": closeness.unbranded_similarity_ratio,
                "unbranded_source": closeness.unbranded_source,
                "thresholds": {
                    "min_similarity": thresholds.min_similarity,
                    "min_margin_over_unbranded": thresholds.min_margin_over_unbranded,
                    "min_margin_over_next_brand": thresholds.min_margin_over_next_brand,
                    "min_default_page_similarity": thresholds.min_default_page_similarity,
                },
                "default_page": None
                if default_page is None
                else {
                    "source": default_page.source,
                    "kind": default_page.default_page.kind.value,
                    "product_name": default_page.default_page.product_name,
                    "similarity_ratio": default_page.similarity_ratio,
                },
            },
            "resemblance_map": None
            if resemblance_map is None
            else {
                "brand_id": resemblance_map.brand_id,
                "reference_source": resemblance_map.reference_source,
                "column_count": resemblance_map.column_count,
                "row_count": resemblance_map.row_count,
                "similarity_drops": list(resemblance_map.similarity_drops),
            },
        }

    @override
    def decode(self, row: Mapping[str, object]) -> VisualBrandCheck:
        stored = _VisualBrandCheckRow.model_validate(row)
        return VisualBrandCheck(
            capture_id=parse_capture_id(stored.capture_id),
            candidate_id=parse_candidate_id(stored.candidate_id),
            checked_at=stored.checked_at,
            matcher_version=stored.matcher_version,
            closeness=_decode_closeness(stored.closeness),
            resemblance_map=None if stored.resemblance_map is None else _decode_map(stored.resemblance_map),
        )


def _decode_closeness(stored: _VisualClosenessRow) -> VisualCloseness:
    thresholds = stored.thresholds
    default_page = stored.default_page
    return VisualCloseness(
        brands=tuple(
            BrandCloseness(
                brand_id=BrandId(brand.brand_id),
                reference_source=brand.reference_source,
                similarity_ratio=brand.similarity_ratio,
            )
            for brand in stored.brands
        ),
        unbranded_similarity_ratio=stored.unbranded_similarity_ratio,
        unbranded_source=stored.unbranded_source,
        thresholds=MatchThresholds(
            min_similarity=thresholds.min_similarity,
            min_margin_over_unbranded=thresholds.min_margin_over_unbranded,
            min_margin_over_next_brand=thresholds.min_margin_over_next_brand,
            min_default_page_similarity=thresholds.min_default_page_similarity,
        ),
        default_page=None
        if default_page is None
        else DefaultPageCloseness(
            source=default_page.source,
            default_page=DefaultPage(
                kind=DefaultPageKind(default_page.kind), product_name=default_page.product_name
            ),
            similarity_ratio=default_page.similarity_ratio,
        ),
    )


def _decode_map(stored: _ResemblanceMapRow) -> ResemblanceMap:
    return ResemblanceMap(
        brand_id=BrandId(stored.brand_id),
        reference_source=stored.reference_source,
        column_count=stored.column_count,
        row_count=stored.row_count,
        similarity_drops=tuple(stored.similarity_drops),
    )
