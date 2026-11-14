import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, override

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.jobs.failure_description import describe_failure
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.common.models.job_run import JobOutcome, SourceFetch, SourceState
from phishing_radar.feeds.interfaces.phishing_feed import PhishingFeed
from phishing_radar.feeds.models.reported_url import FeedSnapshot, ReportedUrl
from phishing_radar.storage.interfaces.record_store import RecordStore

COLLECT_FEEDS_JOB_NAME: Final = "collect-feeds"
DEDUPLICATION_DAYS: Final = 7

type _ReportedUrlKey = tuple[SightingSource, str]

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True, kw_only=True)
class ScheduledFeed:
    """A phishing feed and the least time between two downloads of it, to respect the feed's limits."""

    feed: PhishingFeed
    min_interval_seconds: float = 0.0


class CollectFeedsJob(Job):
    """Fetches each due feed on its own, records how each fetch went, and stores new reported URLs."""

    def __init__(
        self,
        *,
        scheduled_feeds: Sequence[ScheduledFeed],
        reported_url_store: RecordStore[ReportedUrl],
        source_fetch_store: RecordStore[SourceFetch],
        clock: Clock,
    ) -> None:
        self._scheduled_feeds = tuple(scheduled_feeds)
        self._reported_url_store = reported_url_store
        self._source_fetch_store = source_fetch_store
        self._clock = clock
        self._stored_at_by_key: dict[_ReportedUrlKey, datetime] | None = None

    @property
    @override
    def name(self) -> str:
        return COLLECT_FEEDS_JOB_NAME

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        due_feeds = self._find_due_feeds()
        new_url_count = 0
        failed_sources: list[str] = []
        for feed in due_feeds:
            snapshot = self._fetch(feed)
            if snapshot is None:
                failed_sources.append(feed.source.value)
                continue
            new_url_count += self._store_new_urls(snapshot)
        if due_feeds and len(failed_sources) == len(due_feeds):
            raise SourceUnavailableError(f"every due feed failed: {', '.join(failed_sources)}")
        fetched_count = len(due_feeds) - len(failed_sources)
        return JobOutcome(
            item_count=new_url_count, message=f"{fetched_count} of {len(due_feeds)} due feeds fetched"
        )

    def _find_due_feeds(self) -> list[PhishingFeed]:
        now = self._clock.now()
        longest_interval_seconds = max(
            (feed.min_interval_seconds for feed in self._scheduled_feeds), default=0.0
        )
        last_fetched_at_by_source_id: dict[str, datetime] = {}
        if longest_interval_seconds > 0:
            since = now - timedelta(seconds=longest_interval_seconds)
            for fetch in self._source_fetch_store.find_since(since):
                if fetch.state is not SourceState.SKIPPED:
                    last_fetched_at_by_source_id[fetch.source_id] = fetch.fetched_at
        due_feeds: list[PhishingFeed] = []
        for scheduled_feed in self._scheduled_feeds:
            last_fetched_at = last_fetched_at_by_source_id.get(scheduled_feed.feed.source.value)
            interval = timedelta(seconds=scheduled_feed.min_interval_seconds)
            if last_fetched_at is None or now - last_fetched_at >= interval:
                due_feeds.append(scheduled_feed.feed)
        return due_feeds

    def _fetch(self, feed: PhishingFeed) -> FeedSnapshot | None:
        try:
            return feed.fetch_reported_urls()
        except Exception as error:
            logger.exception("feed %s failed", feed.source.value)
            failure = SourceFetch(
                source_id=feed.source.value,
                state=SourceState.FAILED,
                fetched_at=self._clock.now(),
                item_count=0,
                skipped_line_count=0,
                message=describe_failure(error),
            )
            self._source_fetch_store.save([failure])
            return None

    def _store_new_urls(self, snapshot: FeedSnapshot) -> int:
        stored_at_by_key = self._current_stored_at_by_key()
        new_urls = _keep_new(snapshot.reported_urls, stored_at_by_key)
        self._reported_url_store.save(new_urls)
        stored_at_by_key.update((_key_of(reported_url), reported_url.seen_at) for reported_url in new_urls)
        fetch = SourceFetch(
            source_id=snapshot.source.value,
            state=SourceState.OK,
            fetched_at=snapshot.fetched_at,
            item_count=len(snapshot.reported_urls),
            skipped_line_count=snapshot.skipped_line_count,
            message=f"{len(new_urls)} new",
        )
        self._source_fetch_store.save([fetch])
        logger.info(
            "feed %s: %d listed, %d new", snapshot.source.value, len(snapshot.reported_urls), len(new_urls)
        )
        return len(new_urls)

    def _current_stored_at_by_key(self) -> dict[_ReportedUrlKey, datetime]:
        since = self._clock.now() - timedelta(days=DEDUPLICATION_DAYS)
        if self._stored_at_by_key is None:
            self._stored_at_by_key = {
                _key_of(reported_url): reported_url.seen_at
                for reported_url in self._reported_url_store.find_since(since)
            }
        else:
            self._stored_at_by_key = {
                key: stored_at for key, stored_at in self._stored_at_by_key.items() if stored_at >= since
            }
        return self._stored_at_by_key


def _keep_new(
    reported_urls: Sequence[ReportedUrl], stored_at_by_key: Mapping[_ReportedUrlKey, datetime]
) -> list[ReportedUrl]:
    window = timedelta(days=DEDUPLICATION_DAYS)
    kept_at_by_key: dict[_ReportedUrlKey, datetime] = {}
    new_urls: list[ReportedUrl] = []
    for reported_url in reported_urls:
        key = _key_of(reported_url)
        stored_at = kept_at_by_key.get(key, stored_at_by_key.get(key))
        if stored_at is None or reported_url.seen_at - stored_at >= window:
            kept_at_by_key[key] = reported_url.seen_at
            new_urls.append(reported_url)
    return new_urls


def _key_of(reported_url: ReportedUrl) -> _ReportedUrlKey:
    return (reported_url.source, str(reported_url.url))
