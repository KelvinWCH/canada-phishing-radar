import re
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from phishing_radar.brand_matching.models.resemblance_map import ResemblanceMap
from phishing_radar.brand_matching.models.visual_closeness import DefaultPageCloseness, VisualCloseness
from phishing_radar.candidates.models.candidate import CandidateId, parse_candidate_id
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_utc
from phishing_radar.evidence.models.evidence import CaptureId, VisualBrandMatch, parse_capture_id

_MATCHER_VERSION_PATTERN: Final = re.compile(r"[0-9a-z][0-9a-z.-]{0,63}")


@dataclass(frozen=True, slots=True, kw_only=True)
class VisualBrandCheck:
    """What the brand matcher made of one sandbox screenshot: how close it came to each brand, and the match.

    ``matcher_version`` names the encoder, references and thresholds used, so a check made with older ones
    is redone once newer ones are installed. A check with no match is kept too: it means "looked, and the
    page resembles none of the brands", which is different from never having looked.

    ``resemblance_map`` shows which parts of the page its resemblance to the closest brand depends on. The
    matcher draws one only for screenshots within reach of a match, a few a run, so a later check of the
    same capture and version may add it; the newest check of a capture is the one that counts.
    """

    capture_id: CaptureId
    candidate_id: CandidateId
    checked_at: datetime
    matcher_version: str
    closeness: VisualCloseness
    resemblance_map: ResemblanceMap | None = None

    def __post_init__(self) -> None:
        parse_capture_id(self.capture_id)
        parse_candidate_id(self.candidate_id)
        require_utc(self.checked_at, field_name="checked_at")
        if not _MATCHER_VERSION_PATTERN.fullmatch(self.matcher_version):
            raise InvalidValueError(
                "matcher version must be 1 to 64 lowercase letters, digits, dots or dashes: "
                f"{self.matcher_version!r}"
            )
        resemblance_map = self.resemblance_map
        closest = self.closeness.closest
        if resemblance_map is not None and (resemblance_map.brand_id, resemblance_map.reference_source) != (
            closest.brand_id,
            closest.reference_source,
        ):
            raise InvalidValueError("a resemblance map must be drawn against the closest reference page")

    @property
    def visual_brand_match(self) -> VisualBrandMatch | None:
        return self.closeness.find_match()

    @property
    def visual_default_page(self) -> DefaultPageCloseness | None:
        return self.closeness.find_default_page()
