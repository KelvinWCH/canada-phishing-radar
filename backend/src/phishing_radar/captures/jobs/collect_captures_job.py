from datetime import UTC, datetime, timedelta
from typing import Final, override

from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.captures.interfaces.capture_queue import CaptureQueue
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.models.job_run import JobOutcome
from phishing_radar.evidence.models.evidence import PageCodeRecord, PageRecord, PageVisitRecord
from phishing_radar.storage.interfaces.record_store import RecordStore

COLLECT_CAPTURES_JOB_NAME: Final = "collect-captures"
COLLECTION_OVERLAP: Final = timedelta(hours=1)
EARLIEST_CAPTURE_AT: Final = datetime(1970, 1, 1, tzinfo=UTC)

type PageKey = tuple[CandidateId, datetime]


class CollectCapturesJob(Job):
    """Reads the sandbox's finished captures and saves the ones the stores don't have yet."""

    def __init__(
        self,
        *,
        capture_queue: CaptureQueue,
        pages: RecordStore[PageRecord],
        page_codes: RecordStore[PageCodeRecord],
        page_visits: RecordStore[PageVisitRecord],
    ) -> None:
        self._capture_queue = capture_queue
        self._pages = pages
        self._page_codes = page_codes
        self._page_visits = page_visits

    @property
    @override
    def name(self) -> str:
        return COLLECT_CAPTURES_JOB_NAME

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        since = EARLIEST_CAPTURE_AT if last_success_at is None else last_success_at - COLLECTION_OVERLAP
        finished_pages = self._capture_queue.find_finished_pages(since)
        saved_keys = {_key(page) for page in self._pages.find_since(since) if page.urlscan_result_url is None}
        new_pages: list[PageRecord] = []
        for page in finished_pages:
            key = _key(page)
            if page.urlscan_result_url is None and key not in saved_keys:
                saved_keys.add(key)
                new_pages.append(page)
        self._pages.save(new_pages)
        new_page_codes = self._save_new_page_codes(since)
        new_page_visits = self._save_new_page_visits(since)
        return JobOutcome(
            item_count=len(new_pages),
            message=(
                f"{len(new_pages)} new sandbox pages of {len(finished_pages)} finished captures read, "
                f"{new_page_codes} with their code, {new_page_visits} with their redirects"
            ),
        )

    def _save_new_page_codes(self, since: datetime) -> int:
        saved_keys = {_key(record) for record in self._page_codes.find_since(since)}
        new_page_codes: list[PageCodeRecord] = []
        for record in self._capture_queue.find_finished_page_codes(since):
            key = _key(record)
            if key not in saved_keys:
                saved_keys.add(key)
                new_page_codes.append(record)
        self._page_codes.save(new_page_codes)
        return len(new_page_codes)

    def _save_new_page_visits(self, since: datetime) -> int:
        saved_keys = {_key(record) for record in self._page_visits.find_since(since)}
        new_page_visits: list[PageVisitRecord] = []
        for record in self._capture_queue.find_finished_page_visits(since):
            key = _key(record)
            if key not in saved_keys:
                saved_keys.add(key)
                new_page_visits.append(record)
        self._page_visits.save(new_page_visits)
        return len(new_page_visits)


def _key(record: PageRecord | PageCodeRecord | PageVisitRecord) -> PageKey:
    return (record.candidate_id, record.captured_at)
