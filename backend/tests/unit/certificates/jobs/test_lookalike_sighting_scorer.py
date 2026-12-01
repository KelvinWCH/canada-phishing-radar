import logging
from collections.abc import Sequence
from datetime import timedelta
from typing import override

import pytest

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import Candidate, candidate_id_for
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.jobs.lookalike_sighting_scorer import LookalikeSightingScorer
from phishing_radar.certificates.models.certificate_stream_minute import (
    CertificateStreamMinute,
    minute_start_of,
)
from phishing_radar.certificates.models.live_activity import LiveActivity
from phishing_radar.certificates.models.lookalike_sighting import LookalikeSighting
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_risk_model import FakeRiskModel


class _FailingRiskModel(FakeRiskModel):
    """Raises on its first ``failing_call_count`` scorings, then scores like the fake."""

    def __init__(self, clock: FakeClock, *, failing_call_count: int) -> None:
        super().__init__(clock)
        self.call_count = 0
        self._failing_call_count = failing_call_count

    @override
    def score(self, candidates: Sequence[Candidate], evidence: Sequence[Evidence]) -> list[RiskScore]:
        self.call_count += 1
        if self.call_count <= self._failing_call_count:
            raise RuntimeError("model folder unreadable")
        return super().score(candidates, evidence)


def _sighting(clock: FakeClock, name: str, *, seconds_ago: int) -> LookalikeSighting:
    domain_name = DomainName.parse(name)
    return LookalikeSighting(
        sighting=Sighting(
            domain_name=domain_name,
            source=SightingSource.CERTIFICATE_STREAM,
            seen_at=clock.now() - timedelta(seconds=seconds_ago),
        ),
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=BrandId("examplebank"),
            match_kind=MatchKind.COMBO,
            matched_text="examplebank",
            similarity_ratio=1.0,
        ),
    )


def _activity(clock: FakeClock, *names: str) -> LiveActivity:
    return LiveActivity(
        generated_at=clock.now(),
        stream_minutes=(
            CertificateStreamMinute(
                minute_start=minute_start_of(clock.now()),
                certificate_count=100,
                candidate_certificate_count=1,
            ),
        ),
        newest_sightings=tuple(_sighting(clock, name, seconds_ago=index) for index, name in enumerate(names)),
    )


def _scores(activity: LiveActivity) -> dict[str, float | None]:
    return {
        str(item.sighting.domain_name): None if item.risk_score is None else item.risk_score.value
        for item in activity.newest_sightings
    }


def test_gives_each_sighting_the_models_score_for_its_name() -> None:
    clock = FakeClock()
    model = FakeRiskModel(clock, score_by_domain_name={"examplebank-login.test": 0.93})

    scored = LookalikeSightingScorer(model).score(
        _activity(clock, "examplebank-login.test", "examplebank.test")
    )

    assert _scores(scored) == {"examplebank-login.test": 0.93, "examplebank.test": 0.6}
    first = scored.newest_sightings[0].risk_score
    assert first is not None
    assert first.level is RiskLevel.HIGH
    assert first.candidate_id == candidate_id_for(DomainName.parse("examplebank-login.test"))


def test_scores_with_no_evidence_since_the_stream_has_none_yet() -> None:
    clock = FakeClock()
    model = FakeRiskModel(clock)

    LookalikeSightingScorer(model).score(_activity(clock, "examplebank-login.test"))

    assert model.scored_evidence == [
        Evidence(candidate_id=candidate_id_for(DomainName.parse("examplebank-login.test")))
    ]


def test_scores_a_name_once_while_it_stays_among_the_newest() -> None:
    clock = FakeClock()
    model = FakeRiskModel(clock)
    scorer = LookalikeSightingScorer(model)

    scorer.score(_activity(clock, "examplebank-login.test"))
    scorer.score(_activity(clock, "examplebank-pay.test", "examplebank-login.test"))

    assert len(model.scored_evidence) == 2


def test_scores_a_name_again_after_it_left_the_newest_and_came_back() -> None:
    clock = FakeClock()
    model = FakeRiskModel(clock)
    scorer = LookalikeSightingScorer(model)

    scorer.score(_activity(clock, "examplebank-login.test"))
    scorer.score(_activity(clock, "examplebank-pay.test"))
    scorer.score(_activity(clock, "examplebank-login.test"))

    assert len(model.scored_evidence) == 3


def test_a_failing_model_leaves_the_sightings_unscored_and_is_logged_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    clock = FakeClock()
    model = _FailingRiskModel(clock, failing_call_count=2)
    scorer = LookalikeSightingScorer(model)

    with caplog.at_level(logging.INFO):
        first = scorer.score(_activity(clock, "examplebank-login.test"))
        second = scorer.score(_activity(clock, "examplebank-login.test"))
        third = scorer.score(_activity(clock, "examplebank-login.test"))

    assert _scores(first) == _scores(second) == {"examplebank-login.test": None}
    assert _scores(third) == {"examplebank-login.test": 0.6}
    warnings = [record for record in caplog.records if record.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "scoring the live sightings again" in caplog.text


def test_keeps_the_activity_otherwise_as_it_was() -> None:
    clock = FakeClock()
    activity = _activity(clock, "examplebank-login.test")

    scored = LookalikeSightingScorer(FakeRiskModel(clock)).score(activity)

    assert scored.generated_at == activity.generated_at
    assert scored.stream_minutes == activity.stream_minutes
    assert [item.sighting for item in scored.newest_sightings] == [
        item.sighting for item in activity.newest_sightings
    ]
