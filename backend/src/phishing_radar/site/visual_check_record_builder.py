from collections.abc import Mapping, Sequence
from typing import Final

from phishing_radar.brand_matching.models.brand_reference import BrandReference
from phishing_radar.brand_matching.models.resemblance_map import ResemblanceMap
from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.brand_matching.models.visual_closeness import BrandCloseness
from phishing_radar.evidence.models.evidence import CaptureId, PageRecord
from phishing_radar.site import contract

SIMILARITY_DECIMALS: Final = 4
URLSCAN_RESULT_URL_PREFIX: Final = "https://urlscan.io/result/"


class VisualCheckRecordBuilder:
    """Finds the check of the screenshot a candidate's page shows, and describes it for the site."""

    def __init__(
        self,
        *,
        check_by_capture_id: Mapping[CaptureId, VisualBrandCheck],
        brand_references: Sequence[BrandReference],
    ) -> None:
        self._check_by_capture_id = check_by_capture_id
        self._reference_by_source = {reference.source: reference for reference in brand_references}

    def build(self, page: PageRecord | None) -> contract.VisualCheckRecord | None:
        if page is None or page.capture_id is None:
            return None
        check = self._check_by_capture_id.get(page.capture_id)
        if check is None:
            return None
        closeness = check.closeness
        thresholds = closeness.thresholds
        listed = closeness.brands[: contract.MAX_VISUAL_CHECK_BRANDS]
        return contract.VisualCheckRecord(
            checked_at=check.checked_at,
            matcher_version=check.matcher_version,
            is_match=check.visual_brand_match is not None,
            brands=[self._brand_record(brand) for brand in listed],
            other_brand_count=len(closeness.brands) - len(listed),
            unbranded_similarity=_rounded(closeness.unbranded_similarity_ratio),
            required_similarity=round(closeness.required_similarity_ratio, SIMILARITY_DECIMALS),
            thresholds=contract.MatchThresholdsRecord(
                min_similarity=thresholds.min_similarity,
                min_margin_over_unbranded=thresholds.min_margin_over_unbranded,
                min_margin_over_next_brand=thresholds.min_margin_over_next_brand,
                min_default_page_similarity=thresholds.min_default_page_similarity,
            ),
            resemblance_map=None if check.resemblance_map is None else _map_record(check.resemblance_map),
            default_page=None
            if closeness.default_page is None
            else contract.DefaultPageClosenessRecord(
                kind=closeness.default_page.default_page.kind,
                product_name=closeness.default_page.default_page.product_name,
                similarity=round(closeness.default_page.similarity_ratio, SIMILARITY_DECIMALS),
                is_match=check.visual_default_page is not None,
            ),
        )

    def _brand_record(self, brand: BrandCloseness) -> contract.BrandClosenessRecord:
        reference = self._reference_by_source.get(brand.reference_source)
        return contract.BrandClosenessRecord(
            brand_id=brand.brand_id,
            similarity=round(brand.similarity_ratio, SIMILARITY_DECIMALS),
            reference_page=None
            if reference is None or reference.brand_id != brand.brand_id
            else contract.ReferencePageRecord(
                shows=reference.shows,
                urlscan_result_url=f"{URLSCAN_RESULT_URL_PREFIX}{reference.urlscan_scan_id}/",
            ),
        )


def _rounded(similarity: float | None) -> float | None:
    return None if similarity is None else round(similarity, SIMILARITY_DECIMALS)


def _map_record(resemblance_map: ResemblanceMap) -> contract.ResemblanceMapRecord:
    return contract.ResemblanceMapRecord(
        column_count=resemblance_map.column_count,
        row_count=resemblance_map.row_count,
        similarity_drops=[round(drop, SIMILARITY_DECIMALS) for drop in resemblance_map.similarity_drops],
    )
