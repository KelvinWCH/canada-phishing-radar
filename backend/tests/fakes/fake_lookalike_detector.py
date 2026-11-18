from typing import Final, override

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.interfaces.lookalike_detector import LookalikeDetector
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind

FAKE_BRAND_ID: Final = BrandId("examplebank")
FAKE_BRAND_WORD: Final = "examplebank"
FAKE_BRAND_TARGET_TEXT: Final = "Example Bank"


class FakeLookalikeDetector(LookalikeDetector):
    """Matches names containing ``examplebank``, and feed targets naming "Example Bank"; counts calls."""

    def __init__(self) -> None:
        self.detect_count = 0
        self.certificate_name_count = 0
        self.feed_target_count = 0

    @override
    def detect(self, domain_name: DomainName) -> LookalikeMatch | None:
        self.detect_count += 1
        return _match(domain_name)

    @override
    def detect_certificate_name(self, domain_name: DomainName) -> LookalikeMatch | None:
        self.certificate_name_count += 1
        return _match(domain_name)

    @override
    def detect_feed_target(self, domain_name: DomainName, target_text: str) -> LookalikeMatch | None:
        self.feed_target_count += 1
        if target_text != FAKE_BRAND_TARGET_TEXT:
            return None
        return LookalikeMatch(
            domain_name=domain_name,
            brand_id=FAKE_BRAND_ID,
            match_kind=MatchKind.FEED_TARGET,
            matched_text=target_text,
            similarity_ratio=1.0,
        )


def _match(domain_name: DomainName) -> LookalikeMatch | None:
    if FAKE_BRAND_WORD not in str(domain_name):
        return None
    return LookalikeMatch(
        domain_name=domain_name,
        brand_id=FAKE_BRAND_ID,
        match_kind=MatchKind.COMBO,
        matched_text=FAKE_BRAND_WORD,
        similarity_ratio=1.0,
    )
