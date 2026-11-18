from datetime import datetime
from typing import override

from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.captures.interfaces.capture_queue import CaptureQueue
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import CaptureId, PageCodeRecord, PageRecord, PageVisitRecord


class FakeCaptureQueue(CaptureQueue):
    """Keeps queued jobs in a list, returns the finished pages, page codes and visits a test gives it, and
    counts ``finished_count``.

    ``refused_candidate_ids`` play candidates with a recent capture: ``enqueue`` returns ``None`` for them.
    ``unreadable_job_count`` adds pending jobs whose files can't be read. ``read_screenshot`` returns what
    ``screenshot_by_capture_id`` holds.
    """

    def __init__(self, finished_count: int = 0) -> None:
        self._finished_count = finished_count
        self.counted_since: list[datetime] = []
        self.queued: list[tuple[CandidateId, Url]] = []
        self.refused_candidate_ids: set[CandidateId] = set()
        self.unreadable_job_count = 0
        self.finished_pages: list[PageRecord] = []
        self.pages_asked_since: list[datetime] = []
        self.finished_page_codes: list[PageCodeRecord] = []
        self.finished_page_visits: list[PageVisitRecord] = []
        self.screenshot_by_capture_id: dict[CaptureId, bytes] = {}

    @override
    def enqueue(self, candidate_id: CandidateId, url: Url) -> CaptureId | None:
        if candidate_id in self.refused_candidate_ids:
            return None
        self.queued.append((candidate_id, url))
        return CaptureId(f"{candidate_id}{len(self.queued):04x}")

    @override
    def count_pending_jobs(self) -> int:
        return len(self.queued) + self.unreadable_job_count

    @override
    def find_pending_candidate_ids(self) -> frozenset[CandidateId]:
        return frozenset(candidate_id for candidate_id, _ in self.queued)

    @override
    def find_finished_pages(self, since: datetime) -> list[PageRecord]:
        self.pages_asked_since.append(since)
        pages = [page for page in self.finished_pages if page.captured_at >= since]
        return sorted(pages, key=lambda page: (page.captured_at, page.candidate_id))

    @override
    def find_finished_page_codes(self, since: datetime) -> list[PageCodeRecord]:
        page_codes = [record for record in self.finished_page_codes if record.captured_at >= since]
        return sorted(page_codes, key=lambda record: (record.captured_at, record.candidate_id))

    @override
    def find_finished_page_visits(self, since: datetime) -> list[PageVisitRecord]:
        page_visits = [record for record in self.finished_page_visits if record.captured_at >= since]
        return sorted(page_visits, key=lambda record: (record.captured_at, record.candidate_id))

    @override
    def count_finished_since(self, since: datetime) -> int:
        self.counted_since.append(since)
        return self._finished_count

    @override
    def read_screenshot(self, capture_id: CaptureId) -> bytes | None:
        return self.screenshot_by_capture_id.get(capture_id)
