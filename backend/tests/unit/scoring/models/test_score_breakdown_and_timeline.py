from datetime import UTC, date, datetime, timedelta, timezone

import pytest

from phishing_radar.candidates.models.candidate_timeline import TimelineEvent, TimelineEventKind
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.scoring.models.risk_score import ScoreReason
from phishing_radar.scoring.models.score_breakdown import ContributionScale, NameSpan, ScoreBreakdown

BRAND_REASON = ScoreReason(feature="brand_similarity", label="Contains 'examplebank'", contribution=1.2)
LENGTH_REASON = ScoreReason(feature="name_length", label="Name is 22 characters", contribution=-0.2)


def _breakdown(
    *,
    reasons: tuple[ScoreReason, ...] = (BRAND_REASON, LENGTH_REASON),
    spans: tuple[NameSpan, ...] = (NameSpan(feature="brand_similarity", start=0, end=11),),
    score: float = 0.4,
) -> ScoreBreakdown:
    return ScoreBreakdown(
        model_version="risk-model-v1",
        scale=ContributionScale.LOG_ODDS,
        base_value=-1.4,
        reasons=reasons,
        raw_value=-0.4,
        uncalibrated_score=0.4013,
        score=score,
        spans=spans,
    )


def test_a_breakdown_holds_its_reasons_and_spans() -> None:
    breakdown = _breakdown()

    assert [reason.feature for reason in breakdown.reasons] == ["brand_similarity", "name_length"]
    assert breakdown.spans == (NameSpan(feature="brand_similarity", start=0, end=11),)


def test_a_breakdown_lists_each_feature_once() -> None:
    with pytest.raises(InvalidValueError, match="once"):
        _breakdown(reasons=(BRAND_REASON, BRAND_REASON))


def test_a_span_must_belong_to_a_feature_in_the_breakdown() -> None:
    with pytest.raises(InvalidValueError, match="span"):
        _breakdown(spans=(NameSpan(feature="hyphen_count", start=11, end=12),))


def test_a_breakdowns_scores_are_ratios() -> None:
    with pytest.raises(InvalidValueError):
        _breakdown(score=1.2)


@pytest.mark.parametrize(("start", "end"), [(-1, 3), (4, 4), (5, 2)])
def test_a_span_needs_a_start_before_its_end(start: int, end: int) -> None:
    with pytest.raises(InvalidValueError, match="start < end"):
        NameSpan(feature="brand_similarity", start=start, end=end)


def test_a_timeline_event_may_know_only_its_day() -> None:
    event = TimelineEvent(kind=TimelineEventKind.REGISTERED, occurred_on=date(2026, 12, 1))

    assert event.occurred_at is None


def test_a_timeline_events_time_must_be_utc_and_on_its_day() -> None:
    moment = datetime(2026, 12, 1, 23, 30, tzinfo=UTC)
    with pytest.raises(InvalidValueError, match="its day"):
        TimelineEvent(kind=TimelineEventKind.FIRST_SEEN, occurred_on=date(2026, 12, 2), occurred_at=moment)
    with pytest.raises(InvalidValueError):
        TimelineEvent(
            kind=TimelineEventKind.FIRST_SEEN,
            occurred_on=date(2026, 12, 1),
            occurred_at=moment.astimezone(timezone(timedelta(hours=-5))),
        )
