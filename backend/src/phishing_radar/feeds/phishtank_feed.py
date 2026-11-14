import csv
import io
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final, override

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.display_text import clean_display_text
from phishing_radar.common.models.errors import InvalidValueError, SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.feed_downloader import FeedDownloader
from phishing_radar.feeds.feed_snapshot_builder import FeedSnapshotBuilder
from phishing_radar.feeds.interfaces.phishing_feed import PhishingFeed
from phishing_radar.feeds.models.reported_url import (
    MAX_REPORTED_URL_LENGTH,
    MAX_TARGET_TEXT_LENGTH,
    FeedSnapshot,
    ReportedUrl,
)
from phishing_radar.http.interfaces.http_client import HttpClient

PHISHTANK_FEED_URL: Final = Url.parse("https://data.phishtank.com/data/online-valid.csv")
PHISHTANK_MAX_BYTES: Final = 32 * 1024 * 1024
PHISHTANK_MIN_FETCH_INTERVAL_SECONDS: Final = 6 * 60 * 60
_URL_COLUMN: Final = "url"
_SUBMISSION_TIME_COLUMN: Final = "submission_time"
_TARGET_COLUMN: Final = "target"
_UNNAMED_TARGET: Final = "other"


@dataclass(frozen=True, slots=True, kw_only=True)
class _ColumnPositions:
    """Where the columns we read sit in each row, and how many columns a full row has."""

    url: int
    submission_time: int
    target: int
    column_count: int


class PhishTankFeed(PhishingFeed):
    """Reads PhishTank's CSV feed, keeping each URL's submission time and targeted organization."""

    def __init__(
        self,
        *,
        http_client: HttpClient,
        clock: Clock,
        feed_url: Url = PHISHTANK_FEED_URL,
        max_bytes: int = PHISHTANK_MAX_BYTES,
    ) -> None:
        self._downloader = FeedDownloader(http_client=http_client, feed_url=feed_url, max_bytes=max_bytes)
        self._clock = clock

    @property
    @override
    def source(self) -> SightingSource:
        return SightingSource.PHISHTANK

    @override
    def fetch_reported_urls(self) -> FeedSnapshot:
        body = self._downloader.download()
        fetched_at = self._clock.now()
        builder = FeedSnapshotBuilder(source=SightingSource.PHISHTANK, fetched_at=fetched_at)
        text_stream = io.TextIOWrapper(io.BytesIO(body), encoding="utf-8-sig", errors="replace", newline="")
        rows = csv.reader(text_stream)
        positions = self._read_header(rows)
        while True:
            try:
                row = next(rows)
            except StopIteration:
                break
            except csv.Error:
                builder.skip_line()
                continue
            if any(cell.strip() for cell in row):
                self._add_row(builder, row, positions, fetched_at=fetched_at)
        return builder.build()

    def _read_header(self, rows: Iterator[list[str]]) -> _ColumnPositions:
        try:
            header = [name.strip().lower() for name in next(rows)]
        except (StopIteration, csv.Error) as error:
            raise SourceUnavailableError(
                f"{self._downloader.feed_url.defanged()} has no CSV header"
            ) from error
        missing_columns = {_URL_COLUMN, _SUBMISSION_TIME_COLUMN, _TARGET_COLUMN} - set(header)
        if missing_columns:
            raise SourceUnavailableError(
                f"{self._downloader.feed_url.defanged()} is missing columns {sorted(missing_columns)}"
            )
        return _ColumnPositions(
            url=header.index(_URL_COLUMN),
            submission_time=header.index(_SUBMISSION_TIME_COLUMN),
            target=header.index(_TARGET_COLUMN),
            column_count=len(header),
        )

    def _add_row(
        self,
        builder: FeedSnapshotBuilder,
        row: list[str],
        positions: _ColumnPositions,
        *,
        fetched_at: datetime,
    ) -> None:
        if len(row) < positions.column_count or len(row[positions.url]) > MAX_REPORTED_URL_LENGTH:
            builder.skip_line()
            return
        try:
            reported_url = ReportedUrl(
                url=Url.parse(row[positions.url]),
                source=SightingSource.PHISHTANK,
                seen_at=fetched_at,
                reported_at=_parse_submission_time(row[positions.submission_time].strip()),
                target_text=_parse_target(row[positions.target]),
            )
        except InvalidValueError:
            builder.skip_line()
            return
        builder.add(reported_url)


def _parse_submission_time(text: str) -> datetime | None:
    try:
        moment = datetime.fromisoformat(text)
        return moment.astimezone(UTC) if moment.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _parse_target(text: str) -> str | None:
    target_text = clean_display_text(text, max_length=MAX_TARGET_TEXT_LENGTH)
    if target_text is None or target_text.casefold() == _UNNAMED_TARGET:
        return None
    return target_text
