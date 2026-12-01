from datetime import UTC, datetime, timedelta, timezone
from typing import Final

import pytest

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.models.certificate_stream_minute import (
    CertificateStreamMinute,
    minute_start_of,
)
from phishing_radar.certificates.models.live_activity import (
    LIVE_MINUTE_COUNT,
    MAX_NEWEST_SIGHTINGS,
    LiveActivity,
)
from phishing_radar.certificates.models.lookalike_sighting import LookalikeSighting
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind

GENERATED_AT: Final = datetime(2026, 12, 9, 5, 11, 52, tzinfo=UTC)


def _minutes(count: int, *, last_minute: datetime = GENERATED_AT) -> tuple[CertificateStreamMinute, ...]:
    current_minute = minute_start_of(last_minute)
    return tuple(
        CertificateStreamMinute(
            minute_start=current_minute - timedelta(minutes=count - 1 - index),
            certificate_count=100,
            candidate_certificate_count=1,
        )
        for index in range(count)
    )


def _match(name: str) -> LookalikeMatch:
    return LookalikeMatch(
        domain_name=DomainName.parse(name),
        brand_id=BrandId("examplebank"),
        match_kind=MatchKind.COMBO,
        matched_text="examplebank",
        similarity_ratio=1.0,
    )


def _lookalike_sighting(
    name: str, seconds_ago: int, *, source: SightingSource = SightingSource.CERTIFICATE_STREAM
) -> LookalikeSighting:
    return LookalikeSighting(
        sighting=Sighting(
            domain_name=DomainName.parse(name),
            source=source,
            seen_at=GENERATED_AT - timedelta(seconds=seconds_ago),
        ),
        lookalike_match=_match(name),
    )


def test_an_activity_ends_with_the_minute_it_was_generated_in() -> None:
    minutes = _minutes(LIVE_MINUTE_COUNT)

    activity = LiveActivity(
        generated_at=GENERATED_AT,
        stream_minutes=minutes,
        newest_sightings=(
            _lookalike_sighting("examplebank-pay.test", 5),
            _lookalike_sighting("examplebank-help.test", 70),
        ),
    )

    assert activity.current_minute.minute_start == datetime(2026, 12, 9, 5, 11, tzinfo=UTC)
    assert activity.finished_minutes == minutes[:-1]
    assert len(activity.finished_minutes) == LIVE_MINUTE_COUNT - 1


@pytest.mark.parametrize(
    "stream_minutes",
    [
        (),
        _minutes(LIVE_MINUTE_COUNT + 1),
        _minutes(3, last_minute=GENERATED_AT - timedelta(minutes=1)),
        (_minutes(3)[1], _minutes(3)[0], _minutes(3)[2]),
        (_minutes(3)[0], _minutes(3)[2]),
    ],
    ids=["no minutes", "more than an hour", "ends before generated_at", "out of order", "a minute missing"],
)
def test_minutes_cover_up_to_an_hour_oldest_first_with_none_missing(
    stream_minutes: tuple[CertificateStreamMinute, ...],
) -> None:
    with pytest.raises(InvalidValueError):
        LiveActivity(generated_at=GENERATED_AT, stream_minutes=stream_minutes, newest_sightings=())


def test_generated_at_must_be_utc() -> None:
    with pytest.raises(InvalidValueError):
        LiveActivity(
            generated_at=GENERATED_AT.astimezone(timezone(timedelta(hours=-5))),
            stream_minutes=_minutes(1),
            newest_sightings=(),
        )


@pytest.mark.parametrize(
    "newest_sightings",
    [
        tuple(
            _lookalike_sighting(f"examplebank-{index}.test", index)
            for index in range(MAX_NEWEST_SIGHTINGS + 1)
        ),
        (_lookalike_sighting("examplebank-pay.test", 5, source=SightingSource.PHISHUNT),),
        (_lookalike_sighting("examplebank-pay.test", 70), _lookalike_sighting("examplebank-help.test", 5)),
        (_lookalike_sighting("examplebank-pay.test", 5), _lookalike_sighting("examplebank-pay.test", 70)),
    ],
    ids=["too many", "from a feed", "oldest first", "a name twice"],
)
def test_sightings_are_the_newest_from_the_stream_newest_first_one_per_name(
    newest_sightings: tuple[LookalikeSighting, ...],
) -> None:
    with pytest.raises(InvalidValueError):
        LiveActivity(generated_at=GENERATED_AT, stream_minutes=_minutes(1), newest_sightings=newest_sightings)


def test_a_lookalike_sighting_needs_a_match_for_the_name_it_saw() -> None:
    with pytest.raises(InvalidValueError):
        LookalikeSighting(
            sighting=Sighting(
                domain_name=DomainName.parse("examplebank-pay.test"),
                source=SightingSource.CERTIFICATE_STREAM,
                seen_at=GENERATED_AT,
            ),
            lookalike_match=_match("examplebank-help.test"),
        )
