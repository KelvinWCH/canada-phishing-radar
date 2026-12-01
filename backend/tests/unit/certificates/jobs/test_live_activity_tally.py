from datetime import UTC, datetime, timedelta
from typing import Final

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.jobs.live_activity_tally import LiveActivityTally
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.certificates.models.live_activity import LIVE_MINUTE_COUNT, MAX_NEWEST_SIGHTINGS
from phishing_radar.certificates.models.lookalike_sighting import LookalikeSighting
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind

START: Final = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)


def _lookalike_sighting(name: str, seen_at: datetime) -> LookalikeSighting:
    domain_name = DomainName.parse(name)
    return LookalikeSighting(
        sighting=Sighting(domain_name=domain_name, source=SightingSource.CERTIFICATE_STREAM, seen_at=seen_at),
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=BrandId("examplebank"),
            match_kind=MatchKind.COMBO,
            matched_text="examplebank",
            similarity_ratio=1.0,
        ),
    )


def _counts(tally: LiveActivityTally, now: datetime) -> list[tuple[datetime, int, int]]:
    return [
        (minute.minute_start, minute.certificate_count, minute.candidate_certificate_count)
        for minute in tally.build_activity(now).stream_minutes
    ]


def test_counts_each_minute_since_watching_began_ending_with_the_current_minute_so_far() -> None:
    tally = LiveActivityTally(watching_since=START + timedelta(seconds=30))
    tally.count_certificate(START + timedelta(seconds=40), [])
    tally.count_certificate(
        START + timedelta(minutes=1, seconds=10),
        [_lookalike_sighting("examplebank-pay.test", START + timedelta(minutes=1, seconds=10))],
    )
    tally.count_certificate(START + timedelta(minutes=1, seconds=20), [])

    activity = tally.build_activity(START + timedelta(minutes=2, seconds=15))

    assert [
        (minute.minute_start, minute.certificate_count, minute.candidate_certificate_count)
        for minute in activity.stream_minutes
    ] == [
        (START, 1, 0),
        (START + timedelta(minutes=1), 2, 1),
        (START + timedelta(minutes=2), 0, 0),
    ]
    assert activity.current_minute == CertificateStreamMinute(
        minute_start=START + timedelta(minutes=2), certificate_count=0, candidate_certificate_count=0
    )


def test_keeps_only_the_last_hour() -> None:
    tally = LiveActivityTally(watching_since=START)
    for minute in range(90):
        tally.count_certificate(START + timedelta(minutes=minute, seconds=5), [])

    counts = _counts(tally, START + timedelta(minutes=89, seconds=30))

    assert len(counts) == LIVE_MINUTE_COUNT
    assert counts[0][0] == START + timedelta(minutes=90 - LIVE_MINUTE_COUNT)
    assert counts[-1][0] == START + timedelta(minutes=89)
    assert {certificate_count for _, certificate_count, _ in counts} == {1}


def test_an_hour_without_certificates_counts_zero_in_every_minute() -> None:
    tally = LiveActivityTally(watching_since=START)
    tally.count_certificate(START, [])

    counts = _counts(tally, START + timedelta(hours=3))

    assert len(counts) == LIVE_MINUTE_COUNT
    assert {certificate_count for _, certificate_count, _ in counts} == {0}


def test_a_certificate_stamped_a_little_ahead_counts_once_its_minute_comes() -> None:
    tally = LiveActivityTally(watching_since=START)
    tally.count_certificate(START + timedelta(seconds=65), [])

    before = _counts(tally, START + timedelta(seconds=55))
    after = _counts(tally, START + timedelta(seconds=70))

    assert before == [(START, 0, 0)]
    assert after == [(START, 0, 0), (START + timedelta(minutes=1), 1, 0)]


def test_a_certificate_stamped_far_ahead_or_before_watching_began_is_left_out() -> None:
    tally = LiveActivityTally(watching_since=START)
    tally.count_certificate(START - timedelta(minutes=5), [])
    tally.count_certificate(START + timedelta(minutes=10), [])

    assert _counts(tally, START + timedelta(seconds=30)) == [(START, 0, 0)]
    assert _counts(tally, START + timedelta(minutes=10, seconds=30))[-1] == (
        START + timedelta(minutes=10),
        0,
        0,
    )


def test_keeps_the_newest_sightings_newest_first_and_no_more_than_the_cap() -> None:
    tally = LiveActivityTally(watching_since=START)
    for index in range(MAX_NEWEST_SIGHTINGS + 5):
        seen_at = START + timedelta(seconds=index)
        tally.count_certificate(seen_at, [_lookalike_sighting(f"examplebank-{index}.test", seen_at)])

    sightings = tally.build_activity(START + timedelta(minutes=1)).newest_sightings

    assert [str(item.sighting.domain_name) for item in sightings] == [
        f"examplebank-{index}.test" for index in reversed(range(5, MAX_NEWEST_SIGHTINGS + 5))
    ]


def test_a_name_seen_again_keeps_its_first_sighting() -> None:
    tally = LiveActivityTally(watching_since=START)
    for seconds in (5, 25):
        seen_at = START + timedelta(seconds=seconds)
        tally.count_certificate(seen_at, [_lookalike_sighting("examplebank-pay.test", seen_at)])

    activity = tally.build_activity(START + timedelta(seconds=30))

    assert [item.sighting.seen_at for item in activity.newest_sightings] == [START + timedelta(seconds=5)]
    assert activity.current_minute.candidate_certificate_count == 2


def test_a_late_sighting_older_than_every_kept_one_is_not_kept_once_the_list_is_full() -> None:
    tally = LiveActivityTally(watching_since=START)
    for index in range(MAX_NEWEST_SIGHTINGS):
        seen_at = START + timedelta(seconds=10 + index)
        tally.count_certificate(seen_at, [_lookalike_sighting(f"examplebank-{index}.test", seen_at)])
    tally.count_certificate(START, [_lookalike_sighting("examplebank-late.test", START)])

    sightings = tally.build_activity(START + timedelta(minutes=1)).newest_sightings

    assert len(sightings) == MAX_NEWEST_SIGHTINGS
    assert "examplebank-late.test" not in {str(item.sighting.domain_name) for item in sightings}
