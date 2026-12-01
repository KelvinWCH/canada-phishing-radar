from datetime import UTC, datetime
from typing import Final

import pytest

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.models.lookalike_sighting import LookalikeSighting
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore

SEEN_AT: Final = datetime(2026, 12, 11, 8, 0, tzinfo=UTC)
NAME: Final = DomainName.parse("examplebank-login.test")


def _match(domain_name: DomainName) -> LookalikeMatch:
    return LookalikeMatch(
        domain_name=domain_name,
        brand_id=BrandId("examplebank"),
        match_kind=MatchKind.COMBO,
        matched_text="examplebank",
        similarity_ratio=1.0,
    )


def _risk_score(domain_name: DomainName) -> RiskScore:
    return RiskScore(
        candidate_id=candidate_id_for(domain_name),
        value=0.9,
        level=RiskLevel.HIGH,
        reasons=(),
        model_version="risk-model-v1",
        scored_at=SEEN_AT,
    )


def _sighting(domain_name: DomainName) -> Sighting:
    return Sighting(domain_name=domain_name, source=SightingSource.CERTIFICATE_STREAM, seen_at=SEEN_AT)


def test_a_sighting_is_unscored_until_the_watcher_scores_it() -> None:
    assert LookalikeSighting(sighting=_sighting(NAME), lookalike_match=_match(NAME)).risk_score is None


def test_keeps_a_score_for_the_sighted_name() -> None:
    risk_score = _risk_score(NAME)

    lookalike_sighting = LookalikeSighting(
        sighting=_sighting(NAME), lookalike_match=_match(NAME), risk_score=risk_score
    )

    assert lookalike_sighting.risk_score == risk_score


def test_rejects_a_score_for_another_name() -> None:
    with pytest.raises(InvalidValueError, match="score must be for the sighted domain name"):
        LookalikeSighting(
            sighting=_sighting(NAME),
            lookalike_match=_match(NAME),
            risk_score=_risk_score(DomainName.parse("examplebank-pay.test")),
        )


def test_rejects_a_match_for_another_name() -> None:
    with pytest.raises(InvalidValueError, match="match must be for the sighted domain name"):
        LookalikeSighting(
            sighting=_sighting(NAME), lookalike_match=_match(DomainName.parse("examplebank-pay.test"))
        )
