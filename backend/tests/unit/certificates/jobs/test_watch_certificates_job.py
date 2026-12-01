import hashlib
import logging
from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime, timedelta
from typing import override

import pytest

from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.jobs.watch_certificates_job import (
    FLUSH_INTERVAL_SECONDS,
    LIVE_ACTIVITY_INTERVAL_SECONDS,
    CertificateWatchStores,
    WatchCertificatesJob,
)
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_name_sample import CertificateNameSample
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.job_run import SourceFetch, SourceState
from phishing_radar.scoring.models.risk_score import RiskLevel
from tests.fakes.fake_certificate_stream import FakeCertificateStream
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_live_activity_publisher import FakeLiveActivityPublisher
from tests.fakes.fake_lookalike_detector import FakeLookalikeDetector
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder
from tests.fakes.fake_risk_model import FakeRiskModel
from tests.fakes.in_memory_candidate_store import InMemoryCandidateStore
from tests.fakes.in_memory_record_store import InMemoryRecordStore

PICKED_NAMES = ("site182.test", "site183.test")
PICKED_LOOKALIKE_NAME = "examplebank-11.test"
PICKED_NAMES_OF_ONE_SITE = tuple(
    f"host{index}.bigcloud.test" for index in (155, 200, 215, 293, 422, 429, 574)
)


def _certificate(seen_at: datetime, *names: str) -> Certificate:
    return Certificate(
        fingerprint=hashlib.sha256("|".join(names).encode() + seen_at.isoformat().encode()).hexdigest(),
        domain_names=frozenset(DomainName.parse(name) for name in names),
        issuer_name="Example CA",
        not_before=None,
        not_after=None,
        seen_at=seen_at,
    )


class _Setup:
    def __init__(self, *, live_activity_publisher: FakeLiveActivityPublisher | None = None) -> None:
        self.clock = FakeClock()
        self.stores = CertificateWatchStores(
            certificates=InMemoryRecordStore(lambda record: record.seen_at),
            sightings=InMemoryRecordStore[Sighting](lambda record: record.seen_at),
            candidates=InMemoryCandidateStore(),
            stream_minutes=InMemoryRecordStore[CertificateStreamMinute](lambda record: record.minute_start),
            source_fetches=InMemoryRecordStore[SourceFetch](lambda record: record.fetched_at),
            certificate_name_samples=InMemoryRecordStore[CertificateNameSample](
                lambda record: record.seen_at
            ),
        )
        self.detector = FakeLookalikeDetector()
        self.live_activity_publisher = live_activity_publisher or FakeLiveActivityPublisher()
        self.risk_model = FakeRiskModel(self.clock, score_by_domain_name={"examplebank-pay.test": 0.9})

    def watch(
        self, batches: list[list[Certificate]], *, seconds_per_batch: float = 5.0
    ) -> FakeCertificateStream:
        stream = FakeCertificateStream(batches, self.clock, seconds_per_batch=seconds_per_batch)
        job = WatchCertificatesJob(
            stream=stream,
            detector=self.detector,
            registrable_name_finder=FakeRegistrableDomainNameFinder(),
            stores=self.stores,
            live_activity_publisher=self.live_activity_publisher,
            risk_model=self.risk_model,
            clock=self.clock,
        )
        job.watch(should_stop=lambda: False)
        return stream


def test_keeps_only_certificates_that_name_a_lookalike() -> None:
    setup = _Setup()
    now = setup.clock.now()
    harmless = _certificate(now, "www.example.com")
    lookalike = _certificate(now, "examplebank-login.test", "www.examplebank-login.test")

    stream = setup.watch([[harmless, lookalike]])

    assert setup.stores.certificates.find_all() == [lookalike]
    names = sorted(str(candidate.domain_name) for candidate in setup.stores.candidates.find_all())
    assert names == ["examplebank-login.test", "www.examplebank-login.test"]
    candidate = setup.stores.candidates.find_all()[0]
    assert candidate.sources == frozenset({SightingSource.CERTIFICATE_STREAM})
    assert all(sighting.url is None for sighting in setup.stores.sightings.find_all())
    assert stream.is_closed


def test_checks_every_name_with_the_stricter_certificate_rules() -> None:
    setup = _Setup()
    now = setup.clock.now()

    setup.watch(
        [[_certificate(now, "www.example.com"), _certificate(now, "examplebank-login.test", "a.test")]]
    )

    assert (setup.detector.certificate_name_count, setup.detector.detect_count) == (3, 0)


def test_counts_every_certificate_in_its_minute() -> None:
    setup = _Setup()
    start = setup.clock.now()
    first_minute = [_certificate(start, "a.example.com"), _certificate(start, "examplebank-pay.test")]
    second_minute = [_certificate(start + timedelta(minutes=1), "b.example.com")]

    setup.watch([first_minute, second_minute], seconds_per_batch=60.0)

    counts = [
        (minute.minute_start, minute.certificate_count, minute.candidate_certificate_count)
        for minute in setup.stores.stream_minutes.find_all()
    ]
    assert counts == [(start, 2, 1), (start + timedelta(minutes=1), 1, 0)]


def test_saves_in_flushes_and_merges_repeat_sightings_of_a_name() -> None:
    setup = _Setup()
    start = setup.clock.now()
    batches = [
        [_certificate(start + timedelta(seconds=index * 60), "examplebank-verify.test")] for index in range(3)
    ]

    setup.watch(batches, seconds_per_batch=60.0)

    candidates = setup.stores.candidates.find_all()
    assert len(candidates) == 1
    assert candidates[0].sighting_count == 3
    assert candidates[0].first_seen_at == start
    assert candidates[0].last_seen_at == start + timedelta(minutes=2)
    assert len(setup.stores.sightings.find_all()) == 3


def test_flushes_finished_minutes_while_watching() -> None:
    setup = _Setup()
    start = setup.clock.now()
    saved_minute_counts: list[int] = []

    class _Recording(InMemoryRecordStore[CertificateStreamMinute]):
        @override
        def save(self, records: Sequence[CertificateStreamMinute]) -> None:
            saved_minute_counts.append(len(records))
            super().save(records)

    setup.stores = CertificateWatchStores(
        certificates=setup.stores.certificates,
        sightings=setup.stores.sightings,
        candidates=setup.stores.candidates,
        stream_minutes=_Recording(lambda record: record.minute_start),
        source_fetches=setup.stores.source_fetches,
        certificate_name_samples=setup.stores.certificate_name_samples,
    )
    minutes = int(FLUSH_INTERVAL_SECONDS // 60) + 2
    batches = [[_certificate(start + timedelta(minutes=index), "c.example.com")] for index in range(minutes)]

    setup.watch(batches, seconds_per_batch=60.0)

    assert len(saved_minute_counts) == 2
    assert sum(saved_minute_counts) == minutes


def test_stops_when_asked_and_still_saves() -> None:
    setup = _Setup()
    now = setup.clock.now()
    stream = FakeCertificateStream(
        [[_certificate(now, "examplebank-help.test")], [_certificate(now, "examplebank-late.test")]],
        setup.clock,
        seconds_per_batch=5.0,
    )
    job = WatchCertificatesJob(
        stream=stream,
        detector=FakeLookalikeDetector(),
        registrable_name_finder=FakeRegistrableDomainNameFinder(),
        stores=setup.stores,
        live_activity_publisher=setup.live_activity_publisher,
        risk_model=setup.risk_model,
        clock=setup.clock,
    )

    job.watch(should_stop=lambda: True)

    assert [str(candidate.domain_name) for candidate in setup.stores.candidates.find_all()] == [
        "examplebank-help.test"
    ]
    assert stream.is_closed


def test_each_timed_flush_records_a_fetch_of_the_stream() -> None:
    setup = _Setup()
    start = setup.clock.now()
    minutes = int(FLUSH_INTERVAL_SECONDS // 60) + 2
    batches = [
        [_certificate(start + timedelta(minutes=index), "d.example.com", "examplebank-desk.test")]
        for index in range(minutes)
    ]

    setup.watch(batches, seconds_per_batch=60.0)

    fetches = setup.stores.source_fetches.find_all()
    assert [(fetch.source_id, fetch.state) for fetch in fetches] == [("certificate_stream", SourceState.OK)]
    assert fetches[0].item_count == int(FLUSH_INTERVAL_SECONDS // 60)
    assert fetches[0].message == "lookalike names: 1"


def test_a_flush_without_certificates_records_a_failed_fetch() -> None:
    setup = _Setup()
    empty_batches: list[list[Certificate]] = [[] for _ in range(int(FLUSH_INTERVAL_SECONDS // 60) + 1)]

    setup.watch(empty_batches, seconds_per_batch=60.0)

    fetches = setup.stores.source_fetches.find_all()
    assert [fetch.state for fetch in fetches] == [SourceState.FAILED]
    assert fetches[0].item_count == 0


def test_publishes_the_live_activity_when_watching_starts_and_then_every_interval() -> None:
    setup = _Setup()
    start = setup.clock.now()
    interval = timedelta(seconds=LIVE_ACTIVITY_INTERVAL_SECONDS)
    empty_batches: list[list[Certificate]] = [[] for _ in range(5)]

    setup.watch(empty_batches, seconds_per_batch=LIVE_ACTIVITY_INTERVAL_SECONDS / 2)

    assert [activity.generated_at for activity in setup.live_activity_publisher.activities] == [
        start,
        start + interval,
        start + 2 * interval,
    ]


def test_the_live_activity_counts_the_current_minute_and_shows_the_newest_lookalikes_first() -> None:
    setup = _Setup()
    start = setup.clock.now()
    batches = [
        [_certificate(start, "a.example.com"), _certificate(start, "examplebank-pay.test")],
        [_certificate(start + timedelta(seconds=5), "examplebank-help.test", "www.examplebank-help.test")],
    ]

    setup.watch(batches, seconds_per_batch=LIVE_ACTIVITY_INTERVAL_SECONDS)

    first, latest = setup.live_activity_publisher.activities
    assert first.current_minute == CertificateStreamMinute(
        minute_start=start, certificate_count=2, candidate_certificate_count=1
    )
    assert latest.finished_minutes == ()
    assert latest.current_minute == CertificateStreamMinute(
        minute_start=start, certificate_count=3, candidate_certificate_count=2
    )
    assert [str(item.sighting.domain_name) for item in latest.newest_sightings] == [
        "examplebank-help.test",
        "www.examplebank-help.test",
        "examplebank-pay.test",
    ]


def test_the_live_activity_scores_each_new_lookalike_once_with_the_risk_model() -> None:
    setup = _Setup()
    start = setup.clock.now()
    batches = [
        [_certificate(start, "examplebank-pay.test")],
        [_certificate(start + timedelta(seconds=5), "examplebank-help.test")],
    ]

    setup.watch(batches, seconds_per_batch=LIVE_ACTIVITY_INTERVAL_SECONDS)

    latest = setup.live_activity_publisher.activities[-1]
    scores = {
        str(item.sighting.domain_name): (item.risk_score.value, item.risk_score.level)
        for item in latest.newest_sightings
        if item.risk_score is not None
    }
    assert scores == {
        "examplebank-pay.test": (0.9, RiskLevel.HIGH),
        "examplebank-help.test": (0.6, RiskLevel.MEDIUM),
    }
    assert len(setup.risk_model.scored_evidence) == 2


def test_the_live_activity_keeps_the_minutes_a_flush_has_saved() -> None:
    setup = _Setup()
    start = setup.clock.now()
    minutes = int(FLUSH_INTERVAL_SECONDS // 60) + 2
    batches = [[_certificate(start + timedelta(minutes=index), "c.example.com")] for index in range(minutes)]

    setup.watch(batches, seconds_per_batch=60.0)

    latest = setup.live_activity_publisher.activities[-1]
    assert [minute.minute_start for minute in latest.stream_minutes] == [
        start + timedelta(minutes=index) for index in range(minutes)
    ]
    assert [minute.certificate_count for minute in latest.stream_minutes] == [1] * minutes
    assert len(setup.stores.stream_minutes.find_all()) == minutes


def test_a_failing_live_publish_is_logged_once_and_watching_and_saving_go_on(
    caplog: pytest.LogCaptureFixture,
) -> None:
    setup = _Setup(live_activity_publisher=FakeLiveActivityPublisher(failing_publish_count=2))
    start = setup.clock.now()
    seconds_apart = timedelta(seconds=LIVE_ACTIVITY_INTERVAL_SECONDS)
    batches = [
        [_certificate(start + index * seconds_apart, f"examplebank-{index}.test")] for index in range(4)
    ]

    with caplog.at_level(logging.INFO, logger="phishing_radar.certificates.jobs.watch_certificates_job"):
        setup.watch(batches, seconds_per_batch=LIVE_ACTIVITY_INTERVAL_SECONDS)

    publisher = setup.live_activity_publisher
    assert (publisher.publish_count, len(publisher.activities)) == (4, 2)
    assert [record.levelno for record in caplog.records].count(logging.WARNING) == 1
    assert "could not publish the live activity" in caplog.text
    assert "publishing the live activity again" in caplog.text
    assert len(setup.stores.candidates.find_all()) == 4
    assert len(publisher.activities[-1].newest_sightings) == 4


class _FailingFirstSampleSave(InMemoryRecordStore[CertificateNameSample]):
    """Fails the first save that has samples, as a full disk would by default, then saves normally."""

    def __init__(self, error: Exception | None = None) -> None:
        super().__init__(lambda record: record.seen_at)
        self._error = error if error is not None else OSError("no space left on device")
        self._has_failed = False

    @override
    def save(self, records: Sequence[CertificateNameSample]) -> None:
        if records and not self._has_failed:
            self._has_failed = True
            raise self._error
        super().save(records)


def _sample_of_its_own_site(name: str, seen_at: datetime) -> CertificateNameSample:
    domain_name = DomainName(name)
    return CertificateNameSample(
        domain_name=domain_name, registrable_domain_name=domain_name, seen_at=seen_at
    )


def _batches_across_one_timed_flush(
    first: list[Certificate], last: list[Certificate]
) -> list[list[Certificate]]:
    batches: list[list[Certificate]] = [[] for _ in range(int(FLUSH_INTERVAL_SECONDS // 60) + 2)]
    batches[0] = first
    batches[-1] = last
    return batches


def test_the_example_names_are_ones_the_sample_picks() -> None:
    names = [*PICKED_NAMES, PICKED_LOOKALIKE_NAME, *PICKED_NAMES_OF_ONE_SITE]

    assert all(int(hashlib.sha256(name.encode()).hexdigest(), 16) % 100 == 0 for name in names)


def test_saves_a_sample_of_the_unflagged_names_with_each_flush() -> None:
    setup = _Setup()
    start = setup.clock.now()
    later = start + timedelta(seconds=FLUSH_INTERVAL_SECONDS + 60)
    saved_batches: list[list[CertificateNameSample]] = []

    class _Recording(InMemoryRecordStore[CertificateNameSample]):
        @override
        def save(self, records: Sequence[CertificateNameSample]) -> None:
            saved_batches.append(list(records))
            super().save(records)

    setup.stores = replace(setup.stores, certificate_name_samples=_Recording(lambda record: record.seen_at))

    setup.watch(
        _batches_across_one_timed_flush(
            [_certificate(start, PICKED_NAMES[0], "site0.test")], [_certificate(later, PICKED_NAMES[1])]
        ),
        seconds_per_batch=60.0,
    )

    assert saved_batches == [
        [_sample_of_its_own_site(PICKED_NAMES[0], start)],
        [_sample_of_its_own_site(PICKED_NAMES[1], later)],
    ]


def test_names_the_lookalike_filter_flagged_are_never_sampled() -> None:
    setup = _Setup()
    now = setup.clock.now()

    setup.watch([[_certificate(now, PICKED_LOOKALIKE_NAME, PICKED_NAMES[0])]])

    candidates = setup.stores.candidates.find_all()
    samples = setup.stores.certificate_name_samples.find_all()
    assert [str(candidate.domain_name) for candidate in candidates] == [PICKED_LOOKALIKE_NAME]
    assert samples == [_sample_of_its_own_site(PICKED_NAMES[0], now)]


def test_keeps_at_most_five_names_of_one_registrable_domain_name_a_day_across_flushes() -> None:
    setup = _Setup()
    start = setup.clock.now()
    later = start + timedelta(seconds=FLUSH_INTERVAL_SECONDS + 60)

    setup.watch(
        _batches_across_one_timed_flush(
            [_certificate(start, *PICKED_NAMES_OF_ONE_SITE[:3])],
            [_certificate(later, *PICKED_NAMES_OF_ONE_SITE[3:])],
        ),
        seconds_per_batch=60.0,
    )

    samples = setup.stores.certificate_name_samples.find_all()
    assert [str(sample.domain_name) for sample in samples] == list(PICKED_NAMES_OF_ONE_SITE[:5])
    assert {str(sample.registrable_domain_name) for sample in samples} == {"bigcloud.test"}


def test_a_failed_sample_save_is_logged_and_drops_its_samples_while_watching_and_saving_go_on(
    caplog: pytest.LogCaptureFixture,
) -> None:
    setup = _Setup()
    start = setup.clock.now()
    later = start + timedelta(seconds=FLUSH_INTERVAL_SECONDS + 60)
    setup.stores = replace(setup.stores, certificate_name_samples=_FailingFirstSampleSave())

    with caplog.at_level(logging.INFO, logger="phishing_radar.certificates.jobs.watch_certificates_job"):
        stream = setup.watch(
            _batches_across_one_timed_flush(
                [_certificate(start, PICKED_NAMES[0], "examplebank-help.test")],
                [_certificate(later, PICKED_NAMES[1], "examplebank-late.test")],
            ),
            seconds_per_batch=60.0,
        )

    candidate_names = sorted(str(candidate.domain_name) for candidate in setup.stores.candidates.find_all())
    assert candidate_names == ["examplebank-help.test", "examplebank-late.test"]
    assert setup.stores.certificate_name_samples.find_all() == [
        _sample_of_its_own_site(PICKED_NAMES[1], later)
    ]
    assert [fetch.state for fetch in setup.stores.source_fetches.find_all()] == [SourceState.OK]
    assert [record.levelno for record in caplog.records].count(logging.WARNING) == 1
    assert "could not save 1 certificate name samples, dropped them: no space left on device" in caplog.text
    assert "1 lookalike names, 1 certificate name samples" in caplog.text
    assert stream.is_closed


def test_a_sample_save_failing_with_any_error_never_saves_certificates_twice_or_stops_the_watch(
    caplog: pytest.LogCaptureFixture,
) -> None:
    setup = _Setup()
    start = setup.clock.now()
    later = start + timedelta(seconds=FLUSH_INTERVAL_SECONDS + 60)
    setup.stores = replace(
        setup.stores, certificate_name_samples=_FailingFirstSampleSave(ValueError("invalid row"))
    )

    with caplog.at_level(logging.INFO, logger="phishing_radar.certificates.jobs.watch_certificates_job"):
        stream = setup.watch(
            _batches_across_one_timed_flush(
                [_certificate(start, PICKED_NAMES[0], "examplebank-help.test")],
                [_certificate(later, PICKED_NAMES[1], "examplebank-late.test")],
            ),
            seconds_per_batch=60.0,
        )

    assert len(setup.stores.certificates.find_all()) == 2
    sighted_names = sorted(str(sighting.domain_name) for sighting in setup.stores.sightings.find_all())
    assert sighted_names == ["examplebank-help.test", "examplebank-late.test"]
    assert setup.stores.certificate_name_samples.find_all() == [
        _sample_of_its_own_site(PICKED_NAMES[1], later)
    ]
    assert "could not save 1 certificate name samples, dropped them: invalid row" in caplog.text
    assert stream.is_closed
