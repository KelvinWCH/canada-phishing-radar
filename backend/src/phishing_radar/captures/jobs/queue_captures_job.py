from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, override

from phishing_radar.candidates.interfaces.candidate_store import CandidateStore
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.captures.interfaces.capture_queue import CaptureQueue
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.job_run import JobOutcome
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import PageRecord
from phishing_radar.scoring.jobs.latest_risk_scores import find_latest_risk_scores
from phishing_radar.scoring.models.risk_score import RiskScore
from phishing_radar.storage.interfaces.record_store import RecordStore

QUEUE_CAPTURES_JOB_NAME: Final = "queue-captures"
MAX_PENDING_CAPTURES: Final = 30
ACTIVE_CANDIDATE_DAYS: Final = 7
LOCAL_NAME_SUFFIXES: Final = (".localhost", ".local", ".localdomain", ".internal", ".home.arpa")


@dataclass(frozen=True, slots=True, kw_only=True)
class CaptureQueueingStores:
    """The stores the queueing job reads: candidates, their scores, and the pages already captured."""

    candidates: CandidateStore
    pages: RecordStore[PageRecord]
    risk_scores: RecordStore[RiskScore]


def build_capture_url(domain_name: DomainName) -> Url:
    """The only address the sandbox is given for a candidate: ``https://<domain name>/``."""
    return Url(scheme="https", host=domain_name, port=None, path="/", query="")


def is_local_name(domain_name: DomainName) -> bool:
    """Whether the name is one only the local network answers for, such as ``printer.local``."""
    name = f".{domain_name}"
    return any(name.endswith(suffix) for suffix in LOCAL_NAME_SUFFIXES)


class QueueCapturesJob(Job):
    """Keeps up to ``MAX_PENDING_CAPTURES`` capture jobs waiting for the sandbox."""

    def __init__(self, *, stores: CaptureQueueingStores, capture_queue: CaptureQueue, clock: Clock) -> None:
        self._stores = stores
        self._capture_queue = capture_queue
        self._clock = clock

    @property
    @override
    def name(self) -> str:
        return QUEUE_CAPTURES_JOB_NAME

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        pending_count = self._capture_queue.count_pending_jobs()
        free_count = MAX_PENDING_CAPTURES - pending_count
        if free_count <= 0:
            return JobOutcome(item_count=0, message=f"{pending_count} already waiting for the sandbox")
        queued_count = 0
        for candidate in self._find_uncaptured_candidates():
            if queued_count == free_count:
                break
            url = build_capture_url(candidate.domain_name)
            if self._capture_queue.enqueue(candidate.candidate_id, url) is not None:
                queued_count += 1
        return JobOutcome(
            item_count=queued_count,
            message=f"{queued_count} queued, {pending_count + queued_count} waiting for the sandbox",
        )

    def _find_uncaptured_candidates(self) -> list[Candidate]:
        active_since = self._clock.now() - timedelta(days=ACTIVE_CANDIDATE_DAYS)
        captured_candidate_ids = {
            page.candidate_id for page in self._stores.pages.find_all() if page.urlscan_result_url is None
        }
        skipped_candidate_ids = captured_candidate_ids | self._capture_queue.find_pending_candidate_ids()
        candidates = [
            candidate
            for candidate in self._stores.candidates.find_all()
            if candidate.last_seen_at >= active_since
            and candidate.candidate_id not in skipped_candidate_ids
            and not is_local_name(candidate.domain_name)
        ]
        latest_score_by_candidate_id = find_latest_risk_scores(self._stores.risk_scores.find_all())
        score_by_candidate_id = {
            candidate_id: risk_score.value
            for candidate_id, risk_score in latest_score_by_candidate_id.items()
        }
        return _rank(candidates, score_by_candidate_id)


def _rank(
    candidates: Iterable[Candidate], score_by_candidate_id: Mapping[CandidateId, float]
) -> list[Candidate]:
    def sort_key(candidate: Candidate) -> tuple[bool, float, float, CandidateId]:
        score = score_by_candidate_id.get(candidate.candidate_id)
        return (
            score is None,
            -(score or 0.0),
            -candidate.last_seen_at.timestamp(),
            candidate.candidate_id,
        )

    return sorted(candidates, key=sort_key)
