import math
import re
from dataclasses import dataclass
from typing import Final

from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.evidence.models.default_page import DefaultPage
from phishing_radar.evidence.models.evidence import VisualBrandMatch

MATCH_DECIMALS: Final = 4
PAGE_SOURCE_PATTERN: Final = r"[a-z]{1,16}:[0-9a-z-]{1,64}"
_PAGE_SOURCE_REGEX: Final = re.compile(PAGE_SOURCE_PATTERN)


def require_similarity_ratio(value: float, *, field_name: str) -> float:
    """``value`` if it is a cosine similarity (finite, from -1 to 1); raises ``InvalidValueError`` if not."""
    if not (math.isfinite(value) and -1.0 <= value <= 1.0):
        raise InvalidValueError(f"{field_name} must be a cosine similarity from -1 to 1, got {value!r}")
    return value


def require_page_source(value: str, *, field_name: str) -> str:
    """``value`` when it names a compared page as the reference file does (``urlscan:<scan id>``)."""
    if not _PAGE_SOURCE_REGEX.fullmatch(value):
        raise InvalidValueError(f"{field_name} must look like 'urlscan:<scan id>', got {value!r}")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class BrandCloseness:
    """How close a screenshot is to one brand: its most similar reference page of that brand."""

    brand_id: BrandId
    reference_source: str
    similarity_ratio: float

    def __post_init__(self) -> None:
        if not self.brand_id:
            raise InvalidValueError("a brand closeness needs a brand id")
        require_page_source(self.reference_source, field_name="reference_source")
        require_similarity_ratio(self.similarity_ratio, field_name="similarity_ratio")


@dataclass(frozen=True, slots=True, kw_only=True)
class DefaultPageCloseness:
    """How close a screenshot is to its closest default page reference: which capture, and what page it is."""

    source: str
    default_page: DefaultPage
    similarity_ratio: float

    def __post_init__(self) -> None:
        require_page_source(self.source, field_name="source")
        require_similarity_ratio(self.similarity_ratio, field_name="similarity_ratio")


@dataclass(frozen=True, slots=True, kw_only=True)
class VisualCloseness:
    """How close one screenshot is to every brand, closest first, and to the closest ordinary pages."""

    brands: tuple[BrandCloseness, ...]
    unbranded_similarity_ratio: float | None
    unbranded_source: str | None
    thresholds: MatchThresholds
    default_page: DefaultPageCloseness | None = None

    def __post_init__(self) -> None:
        if not self.brands:
            raise InvalidValueError("a visual closeness needs at least one brand")
        if len({brand.brand_id for brand in self.brands}) != len(self.brands):
            raise InvalidValueError("a visual closeness lists each brand once")
        similarities = [brand.similarity_ratio for brand in self.brands]
        if similarities != sorted(similarities, reverse=True):
            raise InvalidValueError("a visual closeness lists its brands closest first")
        if (self.unbranded_similarity_ratio is None) != (self.unbranded_source is None):
            raise InvalidValueError("the closest unbranded page needs both its similarity and its source")
        if self.unbranded_similarity_ratio is not None:
            require_similarity_ratio(self.unbranded_similarity_ratio, field_name="unbranded_similarity_ratio")
        if self.unbranded_source is not None:
            require_page_source(self.unbranded_source, field_name="unbranded_source")
        if self.default_page is not None and self.thresholds.min_default_page_similarity is None:
            raise InvalidValueError("a closeness with a default page needs min_default_page_similarity")

    @property
    def closest(self) -> BrandCloseness:
        return self.brands[0]

    @property
    def next_brand(self) -> BrandCloseness | None:
        return self.brands[1] if len(self.brands) > 1 else None

    @property
    def ordinary_similarity_ratio(self) -> float | None:
        similarities = [
            similarity
            for similarity in (
                self.unbranded_similarity_ratio,
                None if self.default_page is None else self.default_page.similarity_ratio,
            )
            if similarity is not None
        ]
        return max(similarities, default=None)

    @property
    def required_similarity_ratio(self) -> float:
        thresholds = self.thresholds
        required = thresholds.min_similarity
        ordinary_similarity = self.ordinary_similarity_ratio
        if ordinary_similarity is not None:
            required = max(required, ordinary_similarity + thresholds.min_margin_over_unbranded)
        next_brand = self.next_brand
        if next_brand is not None:
            required = max(required, next_brand.similarity_ratio + thresholds.min_margin_over_next_brand)
        return required

    def find_match(self) -> VisualBrandMatch | None:
        thresholds = self.thresholds
        similarity = self.closest.similarity_ratio
        if similarity < thresholds.min_similarity:
            return None
        ordinary_similarity = self.ordinary_similarity_ratio
        if (
            ordinary_similarity is not None
            and similarity - ordinary_similarity < thresholds.min_margin_over_unbranded
        ):
            return None
        next_brand = self.next_brand
        if (
            next_brand is not None
            and similarity - next_brand.similarity_ratio < thresholds.min_margin_over_next_brand
        ):
            return None
        return VisualBrandMatch(
            brand_id=self.closest.brand_id, similarity_ratio=round(min(1.0, similarity), MATCH_DECIMALS)
        )

    def find_default_page(self) -> DefaultPageCloseness | None:
        default_page = self.default_page
        cut_off = self.thresholds.min_default_page_similarity
        if default_page is None or cut_off is None or default_page.similarity_ratio < cut_off:
            return None
        return default_page if default_page.similarity_ratio > self.closest.similarity_ratio else None
