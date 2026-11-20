from abc import ABC, abstractmethod
from datetime import datetime

from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import CaptureId, PageCodeRecord, PageRecord, PageVisitRecord


class CaptureQueue(ABC):
    """A queue of sandbox captures: the pipeline adds jobs and later reads the finished results."""

    @abstractmethod
    def enqueue(self, candidate_id: CandidateId, url: Url) -> CaptureId | None: ...

    @abstractmethod
    def count_pending_jobs(self) -> int: ...

    @abstractmethod
    def find_pending_candidate_ids(self) -> frozenset[CandidateId]: ...

    @abstractmethod
    def find_finished_pages(self, since: datetime) -> list[PageRecord]: ...

    @abstractmethod
    def find_finished_page_codes(self, since: datetime) -> list[PageCodeRecord]: ...

    @abstractmethod
    def find_finished_page_visits(self, since: datetime) -> list[PageVisitRecord]: ...

    @abstractmethod
    def count_finished_since(self, since: datetime) -> int: ...

    @abstractmethod
    def read_screenshot(self, capture_id: CaptureId) -> bytes | None: ...
