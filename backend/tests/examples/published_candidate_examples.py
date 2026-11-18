from datetime import UTC, datetime
from typing import Final

from phishing_radar.assessments.models.assessment import AssessmentOutcome
from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site import contract
from phishing_radar.site.defanged_text import defang_domain_name

PUBLISHED_AT: Final = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)


def make_candidate_record(  # noqa: PLR0913
    name: str,
    *,
    risk_score: float,
    risk_level: RiskLevel,
    outcome: AssessmentOutcome = AssessmentOutcome.UNCLEAR,
    match_kind: MatchKind = MatchKind.COMBO,
    brand_id: str = "example-bank",
) -> contract.CandidateRecord:
    """One published candidate with only the facts a review report reads filled in."""
    domain_name = DomainName(name)
    return contract.CandidateRecord(
        candidate_id=candidate_id_for(domain_name),
        display_domain_name=defang_domain_name(domain_name),
        is_internationalized=False,
        brand_id=brand_id,
        brand_display_name="Example Bank",
        match_kind=match_kind,
        matched_text="examplebank",
        risk_score=risk_score,
        risk_level=risk_level,
        reasons=[],
        assessment=contract.AssessmentRecord(outcome=outcome, reasons=[]),
        first_seen_at=PUBLISHED_AT,
        last_seen_at=PUBLISHED_AT,
        sources=[SightingSource.CERTIFICATE_STREAM],
        sighting_count=1,
        reported_url_count=0,
        example_urls=[],
        sightings_by_day=[],
        campaign_id=None,
        registration=None,
        hosting=None,
        certificate=None,
        page=None,
        regulator_warning_ids=[],
    )


def make_candidates_file(records: list[contract.CandidateRecord]) -> contract.CandidatesFile:
    """A ``candidates.json`` holding ``records``."""
    return contract.CandidatesFile(generated_at=PUBLISHED_AT, candidates=records)
