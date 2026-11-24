from collections import Counter, defaultdict
from collections.abc import Sequence

from phishing_radar.brands.models.brand import Brand, BrandId
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site import contract
from phishing_radar.site.published_candidate import PublishedCandidate, count_at_level
from phishing_radar.site.publishing_window import PublishingWindow


class BrandsFileBuilder:
    """One record per catalog brand, most candidates first (ties in brand id order)."""

    def __init__(self, window: PublishingWindow) -> None:
        self._window = window

    def build(self, brands: Sequence[Brand], candidates: Sequence[PublishedCandidate]) -> contract.BrandsFile:
        candidates_by_brand_id: defaultdict[BrandId, list[PublishedCandidate]] = defaultdict(list)
        for candidate in candidates:
            candidates_by_brand_id[candidate.brand.id].append(candidate)
        unique_brands = sorted({brand.id: brand for brand in brands}.values(), key=lambda brand: brand.id)
        records = [self._record(brand, candidates_by_brand_id[brand.id]) for brand in unique_brands]
        return contract.BrandsFile(
            generated_at=self._window.generated_at,
            brands=sorted(records, key=lambda record: -record.candidates),
        )

    def _record(self, brand: Brand, mine: Sequence[PublishedCandidate]) -> contract.BrandRecord:
        count_by_date = Counter(candidate.candidate.first_seen_at.date() for candidate in mine)
        return contract.BrandRecord(
            brand_id=brand.id,
            display_name=brand.display_name,
            category=brand.category,
            official_domain_names=[
                domain_name.unicode_form
                for domain_name in sorted(brand.official_domain_names, key=lambda name: name.value)
            ],
            candidates=len(mine),
            high=count_at_level(mine, RiskLevel.HIGH),
            new_24h=sum(
                1 for candidate in mine if self._window.is_within_last_day(candidate.candidate.first_seen_at)
            ),
            last_seen_at=max((candidate.candidate.last_seen_at for candidate in mine), default=None),
            daily=[contract.DayCount(date=day, count=count_by_date[day]) for day in self._window.dates],
        )
