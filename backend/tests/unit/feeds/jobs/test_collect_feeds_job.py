from collections.abc import Sequence
from datetime import datetime
from typing import override

import pytest

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.errors import RateLimitedError, SourceUnavailableError
from phishing_radar.common.models.job_run import SourceFetch, SourceState
from phishing_radar.feeds.jobs.collect_feeds_job import DEDUPLICATION_DAYS, CollectFeedsJob, ScheduledFeed
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.storage.interfaces.record_store import RecordStore
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_phishing_feed import FakePhishingFeed
from tests.fakes.in_memory_record_store import InMemoryRecordStore

SIX_HOURS_SECONDS = 6 * 3600.0
DAY_SECONDS = 24 * 3600.0


class _Stores:
    def __init__(self) -> None:
        self.reported_urls: InMemoryRecordStore[ReportedUrl] = InMemoryRecordStore(
            lambda record: record.seen_at
        )
        self.source_fetches: InMemoryRecordStore[SourceFetch] = InMemoryRecordStore(
            lambda record: record.fetched_at
        )


class _FlakyRecordStore[T](RecordStore[T]):
    """Fails the next save while ``fails_next_save`` is set, the way a full disk would, then works again."""

    def __init__(self, records: InMemoryRecordStore[T]) -> None:
        self.records = records
        self.fails_next_save = False

    @override
    def save(self, records: Sequence[T]) -> None:
        if self.fails_next_save:
            self.fails_next_save = False
            raise OSError("no space left on device")
        self.records.save(records)

    @override
    def find_since(self, since: datetime) -> list[T]:
        return self.records.find_since(since)

    @override
    def find_all(self) -> list[T]:
        return self.records.find_all()


def _job(stores: _Stores, clock: FakeClock, *scheduled_feeds: ScheduledFeed) -> CollectFeedsJob:
    return CollectFeedsJob(
        scheduled_feeds=scheduled_feeds,
        reported_url_store=stores.reported_urls,
        source_fetch_store=stores.source_fetches,
        clock=clock,
    )


def test_stores_every_listed_url_and_records_the_fetch() -> None:
    clock = FakeClock()
    stores = _Stores()
    feed = FakePhishingFeed(
        SightingSource.PHISHUNT,
        clock,
        urls=["https://examplebank-login.test/", "https://other.example.com/a"],
    )
    feed.skipped_line_count = 2

    outcome = _job(stores, clock, ScheduledFeed(feed=feed)).run(last_success_at=None)

    assert outcome.item_count == 2
    assert outcome.message == "1 of 1 due feeds fetched"
    assert [str(record.url) for record in stores.reported_urls.find_all()] == [
        "https://examplebank-login.test/",
        "https://other.example.com/a",
    ]
    (fetch,) = stores.source_fetches.find_all()
    assert fetch.source_id == "phishunt"
    assert fetch.state is SourceState.OK
    assert (fetch.item_count, fetch.skipped_line_count, fetch.message) == (2, 2, "2 new")


def test_url_still_listed_is_stored_again_only_after_the_deduplication_window() -> None:
    clock = FakeClock()
    stores = _Stores()
    feed = FakePhishingFeed(SightingSource.OPENPHISH, clock, urls=["https://examplebank-login.test/"])
    job = _job(stores, clock, ScheduledFeed(feed=feed))
    job.run(last_success_at=None)

    clock.advance(3600)
    assert job.run(last_success_at=None).item_count == 0
    clock.advance(DEDUPLICATION_DAYS * DAY_SECONDS)
    assert job.run(last_success_at=None).item_count == 1
    assert len(stores.reported_urls.find_all()) == 2


def test_urls_stored_before_a_restart_are_not_stored_again() -> None:
    clock = FakeClock()
    stores = _Stores()
    feed = FakePhishingFeed(SightingSource.OPENPHISH, clock, urls=["https://examplebank-login.test/"])
    _job(stores, clock, ScheduledFeed(feed=feed)).run(last_success_at=None)
    clock.advance(3600)

    outcome = _job(stores, clock, ScheduledFeed(feed=feed)).run(last_success_at=None)

    assert outcome.item_count == 0


def test_urls_a_failed_save_lost_are_stored_on_the_next_run() -> None:
    clock = FakeClock()
    stores = _Stores()
    flaky_store = _FlakyRecordStore(stores.reported_urls)
    feed = FakePhishingFeed(SightingSource.OPENPHISH, clock, urls=["https://examplebank-login.test/"])
    job = CollectFeedsJob(
        scheduled_feeds=[ScheduledFeed(feed=feed)],
        reported_url_store=flaky_store,
        source_fetch_store=stores.source_fetches,
        clock=clock,
    )
    flaky_store.fails_next_save = True
    with pytest.raises(OSError, match="no space left"):
        job.run(last_success_at=None)
    clock.advance(3600)

    outcome = job.run(last_success_at=None)

    assert outcome.item_count == 1
    assert [str(record.url) for record in stores.reported_urls.find_all()] == [
        "https://examplebank-login.test/"
    ]


def test_same_url_in_two_feeds_is_stored_for_each_feed() -> None:
    clock = FakeClock()
    stores = _Stores()
    url = "https://examplebank-login.test/"
    first = FakePhishingFeed(SightingSource.PHISHUNT, clock, urls=[url])
    second = FakePhishingFeed(SightingSource.OPENPHISH, clock, urls=[url, url])

    outcome = _job(stores, clock, ScheduledFeed(feed=first), ScheduledFeed(feed=second)).run(
        last_success_at=None
    )

    assert outcome.item_count == 2


def test_failing_feed_is_recorded_and_does_not_stop_the_others() -> None:
    clock = FakeClock()
    stores = _Stores()
    failing = FakePhishingFeed(
        SightingSource.PHISHTANK, clock, error=SourceUnavailableError("hxxp://data.example.com refused")
    )
    healthy = FakePhishingFeed(SightingSource.PHISHUNT, clock, urls=["https://examplebank-login.test/"])

    outcome = _job(stores, clock, ScheduledFeed(feed=failing), ScheduledFeed(feed=healthy)).run(
        last_success_at=None
    )

    assert outcome.item_count == 1
    assert outcome.message == "1 of 2 due feeds fetched"
    states = {fetch.source_id: fetch.state for fetch in stores.source_fetches.find_all()}
    assert states == {"phishtank": SourceState.FAILED, "phishunt": SourceState.OK}
    failure = next(fetch for fetch in stores.source_fetches.find_all() if fetch.state is SourceState.FAILED)
    assert failure.message == "SourceUnavailableError: hxxp://data[.]example[.]com refused"


def test_job_fails_when_every_due_feed_fails() -> None:
    clock = FakeClock()
    stores = _Stores()
    feeds = [
        FakePhishingFeed(SightingSource.PHISHUNT, clock, error=SourceUnavailableError("down")),
        FakePhishingFeed(SightingSource.OPENPHISH, clock, error=RateLimitedError("slow down")),
    ]

    with pytest.raises(SourceUnavailableError, match="phishunt, openphish"):
        _job(stores, clock, *(ScheduledFeed(feed=feed) for feed in feeds)).run(last_success_at=None)
    assert len(stores.source_fetches.find_all()) == 2


def test_feed_with_a_minimum_interval_waits_for_it_even_after_a_failure() -> None:
    clock = FakeClock()
    stores = _Stores()
    phishtank = FakePhishingFeed(SightingSource.PHISHTANK, clock, error=RateLimitedError("too many requests"))
    phishunt = FakePhishingFeed(SightingSource.PHISHUNT, clock, urls=["https://examplebank-login.test/"])
    job = _job(
        stores,
        clock,
        ScheduledFeed(feed=phishtank, min_interval_seconds=SIX_HOURS_SECONDS),
        ScheduledFeed(feed=phishunt),
    )
    job.run(last_success_at=None)
    phishtank.error = None

    clock.advance(SIX_HOURS_SECONDS - 60)
    job.run(last_success_at=None)
    assert (phishtank.fetch_count, phishunt.fetch_count) == (1, 2)
    clock.advance(60)
    job.run(last_success_at=None)
    assert (phishtank.fetch_count, phishunt.fetch_count) == (2, 3)


def test_minimum_interval_counts_fetches_made_before_a_restart() -> None:
    clock = FakeClock()
    stores = _Stores()
    phishtank = FakePhishingFeed(SightingSource.PHISHTANK, clock, urls=["https://examplebank-login.test/"])
    scheduled = ScheduledFeed(feed=phishtank, min_interval_seconds=SIX_HOURS_SECONDS)
    _job(stores, clock, scheduled).run(last_success_at=None)
    clock.advance(3600)

    outcome = _job(stores, clock, scheduled).run(last_success_at=None)

    assert phishtank.fetch_count == 1
    assert outcome.message == "0 of 0 due feeds fetched"


def test_job_name_is_collect_feeds() -> None:
    assert _job(_Stores(), FakeClock()).name == "collect-feeds"
