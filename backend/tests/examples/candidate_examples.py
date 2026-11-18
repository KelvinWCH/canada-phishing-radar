from datetime import datetime

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind


def make_candidate(name: str, *, last_seen_at: datetime) -> Candidate:
    """A candidate for ``name``, imitating the fictional Example Bank, seen once at ``last_seen_at``."""
    domain_name = DomainName.parse(name)
    return Candidate(
        domain_name=domain_name,
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=BrandId("examplebank"),
            match_kind=MatchKind.COMBO,
            matched_text="examplebank",
            similarity_ratio=1.0,
        ),
        first_seen_at=last_seen_at,
        last_seen_at=last_seen_at,
        sources=frozenset({SightingSource.CERTIFICATE_STREAM}),
        sighting_count=1,
    )
