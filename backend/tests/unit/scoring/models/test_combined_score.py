import math
from datetime import UTC, datetime

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.assessments.models.assessment import (
    Assessment,
    AssessmentOutcome,
    AssessmentReason,
    AssessmentReasonKind,
)
from phishing_radar.brands.models.brand import Brand, BrandCategory, BrandId
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.scoring.models.combined_score import (
    MAX_DETAIL_LENGTH,
    MAX_PUSH,
    NAME_LOG_ODDS_LIMIT,
    AssessedCandidate,
    CombinedScore,
    ScoreSignal,
    ScoreSignalKind,
    hold_log_odds,
)

NOW = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
NEW = ScoreSignal(kind=ScoreSignalKind.REGISTERED_WITHIN_A_WEEK, push=2.5, detail="Registered on 2026-12-08")
FEED = ScoreSignal(kind=ScoreSignalKind.REPORTED_BY_FEED, push=3.0, detail="Listed by Phishunt")
OLD = ScoreSignal(kind=ScoreSignalKind.LONG_REGISTERED, push=-1.0, detail="Registered on 2018-08-04")
EXAMPLE_BANK = Brand(
    id=BrandId("example-bank"),
    display_name="Example Bank",
    category=BrandCategory.BANK,
    official_domain_names=frozenset({DomainName("examplebank.test")}),
    keywords=frozenset({"examplebank"}),
)
UNCLEAR = Assessment(
    outcome=AssessmentOutcome.UNCLEAR,
    reasons=(AssessmentReason(kind=AssessmentReasonKind.NOT_CAPTURED, detail="No page capture yet"),),
)


def _logistic(log_odds: float) -> float:
    return 1 / (1 + math.exp(-log_odds))


def _candidate(brand_id: BrandId = EXAMPLE_BANK.id) -> Candidate:
    domain_name = DomainName("examplebank-login.test")
    return Candidate(
        domain_name=domain_name,
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=brand_id,
            match_kind=MatchKind.COMBO,
            matched_text="examplebank",
            similarity_ratio=1.0,
        ),
        first_seen_at=NOW,
        last_seen_at=NOW,
        sources=frozenset({SightingSource.CERTIFICATE_STREAM}),
        sighting_count=1,
    )


def test_kinds_list_raising_signals_before_lowering_ones() -> None:
    kinds = list(ScoreSignalKind)

    assert kinds.index(ScoreSignalKind.LOOKS_LIKE_THE_BRAND) < kinds.index(ScoreSignalKind.LONG_REGISTERED)
    assert kinds[0] is ScoreSignalKind.REPORTED_BY_FEED
    assert kinds[-1] is ScoreSignalKind.SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME


@pytest.mark.parametrize("push", [0.0, math.inf, -math.inf, math.nan, MAX_PUSH + 0.1, -MAX_PUSH - 0.1])
def test_a_signal_needs_a_finite_nonzero_push_within_the_limit(push: float) -> None:
    with pytest.raises(InvalidValueError):
        ScoreSignal(kind=ScoreSignalKind.REPORTED_BY_FEED, push=push, detail="Listed by Phishunt")


@pytest.mark.parametrize("detail", ["", "   ", "x" * (MAX_DETAIL_LENGTH + 1)])
def test_a_signal_needs_a_detail_of_reasonable_length(detail: str) -> None:
    with pytest.raises(InvalidValueError):
        ScoreSignal(kind=ScoreSignalKind.REPORTED_BY_FEED, push=3.0, detail=detail)


def test_a_score_without_signals_is_the_name_score_when_it_is_within_the_limit() -> None:
    combined = CombinedScore(name_score=0.3, signals=())

    assert combined.value == pytest.approx(0.3)
    assert combined.start == pytest.approx(math.log(0.3 / 0.7))


@pytest.mark.parametrize(
    ("name_score", "held_log_odds"),
    [(1.0, NAME_LOG_ODDS_LIMIT), (0.99, NAME_LOG_ODDS_LIMIT), (0.0, -NAME_LOG_ODDS_LIMIT), (0.5, 0.0)],
)
def test_the_name_scores_log_odds_are_held_within_the_limit(name_score: float, held_log_odds: float) -> None:
    assert hold_log_odds(name_score) == pytest.approx(held_log_odds)
    assert CombinedScore(name_score=name_score, signals=()).start == pytest.approx(held_log_odds)


def test_each_signal_adds_its_push_to_the_held_log_odds() -> None:
    combined = CombinedScore(name_score=1.0, signals=(FEED, NEW, OLD))

    assert combined.value == pytest.approx(_logistic(NAME_LOG_ODDS_LIMIT + 3.0 + 2.5 - 1.0))
    assert combined.has_signal(ScoreSignalKind.LONG_REGISTERED)
    assert not combined.has_signal(ScoreSignalKind.NOT_REGISTERED)


def test_a_large_lowering_push_ends_near_zero_without_overflow() -> None:
    lowest = ScoreSignal(kind=ScoreSignalKind.NOT_REGISTERED, push=-MAX_PUSH, detail="Nobody registered it")

    assert 0 < CombinedScore(name_score=0.0, signals=(lowest,)).value < 0.0001


def test_a_score_rejects_a_kind_listed_twice() -> None:
    with pytest.raises(InvalidValueError, match="at most once"):
        CombinedScore(name_score=0.5, signals=(NEW, NEW))


def test_a_score_rejects_signals_out_of_the_kinds_order() -> None:
    with pytest.raises(InvalidValueError, match="order"):
        CombinedScore(name_score=0.5, signals=(OLD, FEED))


@pytest.mark.parametrize("name_score", [-0.01, 1.01])
def test_a_score_rejects_a_name_score_outside_zero_to_one(name_score: float) -> None:
    with pytest.raises(InvalidValueError):
        CombinedScore(name_score=name_score, signals=())


@given(
    name_score=st.floats(min_value=0.0, max_value=1.0),
    pushes=st.lists(
        st.floats(min_value=-MAX_PUSH, max_value=MAX_PUSH).filter(lambda push: push != 0),
        max_size=len(ScoreSignalKind),
    ),
)
def test_any_name_score_and_pushes_give_a_score_from_zero_to_one(
    name_score: float, pushes: list[float]
) -> None:
    signals = tuple(
        ScoreSignal(kind=kind, push=push, detail="A fact")
        for kind, push in zip(ScoreSignalKind, pushes, strict=False)
    )

    combined = CombinedScore(name_score=name_score, signals=signals)

    assert 0.0 <= combined.value <= 1.0
    assert abs(combined.start) <= NAME_LOG_ODDS_LIMIT + 1e-9


@given(
    lower_name_score=st.floats(min_value=0.0, max_value=1.0),
    higher_name_score=st.floats(min_value=0.0, max_value=1.0),
)
def test_a_higher_name_score_never_gives_a_lower_score_with_the_same_signals(
    lower_name_score: float, higher_name_score: float
) -> None:
    lower_name_score, higher_name_score = sorted((lower_name_score, higher_name_score))

    lower = CombinedScore(name_score=lower_name_score, signals=(NEW, OLD))
    higher = CombinedScore(name_score=higher_name_score, signals=(NEW, OLD))

    assert lower.value <= higher.value


def test_an_assessed_candidate_carries_its_candidates_id() -> None:
    candidate = _candidate()

    assessed = AssessedCandidate(
        candidate=candidate, brand=EXAMPLE_BANK, name_score=0.7, assessment=UNCLEAR, evidence=None
    )

    assert assessed.candidate_id == candidate.candidate_id


def test_an_assessed_candidate_rejects_a_brand_its_match_does_not_name() -> None:
    with pytest.raises(InvalidValueError, match="brand"):
        AssessedCandidate(
            candidate=_candidate(BrandId("another-bank")),
            brand=EXAMPLE_BANK,
            name_score=0.7,
            assessment=UNCLEAR,
            evidence=None,
        )


def test_an_assessed_candidate_rejects_a_name_score_outside_zero_to_one() -> None:
    with pytest.raises(InvalidValueError):
        AssessedCandidate(
            candidate=_candidate(), brand=EXAMPLE_BANK, name_score=1.2, assessment=UNCLEAR, evidence=None
        )
