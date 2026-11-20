import math
from dataclasses import dataclass
from typing import Final

from phishing_radar.brand_matching.models.match_thresholds import MAX_MARGIN
from phishing_radar.brand_matching.models.visual_closeness import require_page_source
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.errors import InvalidValueError

MAX_GRID_SIDE: Final = 32


@dataclass(frozen=True, slots=True, kw_only=True)
class ResemblanceMap:
    """Which parts of a screenshot its resemblance to one brand's reference page depends on."""

    brand_id: BrandId
    reference_source: str
    column_count: int
    row_count: int
    similarity_drops: tuple[float, ...]

    def __post_init__(self) -> None:
        if not self.brand_id:
            raise InvalidValueError("a resemblance map needs a brand id")
        require_page_source(self.reference_source, field_name="reference_source")
        for name, count in (("column_count", self.column_count), ("row_count", self.row_count)):
            if not 1 <= count <= MAX_GRID_SIDE:
                raise InvalidValueError(f"{name} must be from 1 to {MAX_GRID_SIDE}, got {count}")
        if len(self.similarity_drops) != self.column_count * self.row_count:
            raise InvalidValueError("a resemblance map needs one similarity drop per cell")
        if any(not (math.isfinite(drop) and abs(drop) <= MAX_MARGIN) for drop in self.similarity_drops):
            raise InvalidValueError(f"similarity drops must be finite and at most {MAX_MARGIN} either way")
