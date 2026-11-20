from datetime import timedelta

from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.captures.jobs.queue_captures_job import (
    MAX_PENDING_CAPTURES,
    QUEUE_CAPTURES_JOB_NAME,
    CaptureQueueingStores,
    QueueCapturesJob,
    build_capture_url,
)
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import CaptureId, PageRecord
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore
from tests.examples.candidate_examples import make_candidate
from tests.fakes.fake_capture_queue import FakeCaptureQueue
from tests.fakes.fake_clock import FakeClock
from tests.fakes.in_memory_candidate_store import InMemoryCandidateStore
from tests.fakes.in_memory_record_store import InMemoryRecordStore


class _Setup:
    def __init__(self) -> None:
        self.clock = FakeClock()
        self.now = self.clock.now()
        self.stores = CaptureQueueingStores(
            candidates=InMemoryCandidateStore(),
            pages=InMemoryRecordStore[PageRecord](lambda record: record.captured_at),
            risk_scores=InMemoryRecordStore[RiskScore](lambda record: record.scored_at),
        )
        self.capture_queue = FakeCaptureQueue()
        self.job = QueueCapturesJob(stores=self.stores, capture_queue=self.capture_queue, clock=self.clock)

    def add_candidate(self, name: str, *, score: float | None = None, days_ago: float = 0) -> Candidate:
        candidate = make_candidate(name, last_seen_at=self.now - timedelta(days=days_ago))
        self.stores.candidates.save([candidate])
        if score is not None:
            self.stores.risk_scores.save(
                [
                    RiskScore(
                        candidate_id=candidate.candidate_id,
                        value=score,
                        level=RiskLevel.HIGH if score >= 0.5 else RiskLevel.LOW,
                        reasons=(),
                        model_version="test-model",
                        scored_at=self.now,
                    )
                ]
            )
        return candidate

    def queued_names(self) -> list[str]:
        return [str(url.host) for _, url in self.capture_queue.queued]


def _page(candidate: Candidate, *, urlscan_result_url: Url | None = None) -> PageRecord:
    return PageRecord(
        candidate_id=candidate.candidate_id,
        captured_at=FakeClock().now(),
        title=None,
        final_url=None,
        has_login_form=None,
        capture_id=None if urlscan_result_url is not None else CaptureId("00000000000000aa"),
        urlscan_result_url=urlscan_result_url,
    )


def test_the_capture_url_is_the_https_root_of_the_domain_name() -> None:
    url = build_capture_url(DomainName.parse("login.examplebank-pay.test"))

    assert str(url) == "https://login.examplebank-pay.test/"
    assert url == Url.parse("https://login.examplebank-pay.test/")


def test_queues_the_highest_scores_first_then_unscored_candidates_most_recently_seen_first() -> None:
    setup = _Setup()
    setup.add_candidate("examplebank-low.test", score=0.2)
    setup.add_candidate("examplebank-unscored-old.test", days_ago=2)
    setup.add_candidate("examplebank-high.test", score=0.9)
    setup.add_candidate("examplebank-unscored-new.test", days_ago=1)

    outcome = setup.job.run(last_success_at=None)

    assert setup.job.name == QUEUE_CAPTURES_JOB_NAME == "queue-captures"
    assert setup.queued_names() == [
        "examplebank-high.test",
        "examplebank-low.test",
        "examplebank-unscored-new.test",
        "examplebank-unscored-old.test",
    ]
    assert all(str(url) == f"https://{url.host}/" for _, url in setup.capture_queue.queued)
    assert outcome.item_count == 4
    assert outcome.message == "4 queued, 4 waiting for the sandbox"


def test_the_latest_score_ranks_a_candidate() -> None:
    setup = _Setup()
    rescored = setup.add_candidate("examplebank-rescored.test", score=0.95)
    setup.add_candidate("examplebank-steady.test", score=0.6)
    setup.clock.advance(60)
    setup.stores.risk_scores.save(
        [
            RiskScore(
                candidate_id=rescored.candidate_id,
                value=0.1,
                level=RiskLevel.LOW,
                reasons=(),
                model_version="test-model",
                scored_at=setup.clock.now(),
            )
        ]
    )

    setup.job.run(last_success_at=None)

    assert setup.queued_names() == ["examplebank-steady.test", "examplebank-rescored.test"]


def test_skips_candidates_with_a_sandbox_page_but_not_those_with_only_a_urlscan_page() -> None:
    setup = _Setup()
    captured = setup.add_candidate("examplebank-captured.test", score=0.9)
    scanned = setup.add_candidate("examplebank-scanned.test", score=0.8)
    urlscan_result_url = Url.parse("https://urlscan.io/result/00000000-0000-4000-8000-000000000001/")
    setup.stores.pages.save([_page(captured), _page(scanned, urlscan_result_url=urlscan_result_url)])

    setup.job.run(last_success_at=None)

    assert setup.queued_names() == ["examplebank-scanned.test"]


def test_skips_candidates_with_a_job_waiting_and_counts_refused_ones_as_not_queued() -> None:
    setup = _Setup()
    waiting = setup.add_candidate("examplebank-waiting.test", score=0.9)
    refused = setup.add_candidate("examplebank-recent.test", score=0.8)
    setup.add_candidate("examplebank-new.test", score=0.7)
    setup.capture_queue.queued.append((waiting.candidate_id, build_capture_url(waiting.domain_name)))
    setup.capture_queue.refused_candidate_ids.add(refused.candidate_id)

    outcome = setup.job.run(last_success_at=None)

    assert setup.queued_names() == ["examplebank-waiting.test", "examplebank-new.test"]
    assert outcome.item_count == 1
    assert outcome.message == "1 queued, 2 waiting for the sandbox"


def test_skips_candidates_not_seen_in_the_last_week() -> None:
    setup = _Setup()
    setup.add_candidate("examplebank-stale.test", score=0.9, days_ago=8)
    setup.add_candidate("examplebank-active.test", score=0.1, days_ago=6.9)

    setup.job.run(last_success_at=None)

    assert setup.queued_names() == ["examplebank-active.test"]


def test_never_queues_names_only_the_local_network_answers_for() -> None:
    setup = _Setup()
    for name in (
        "examplebank-login.local",
        "examplebank.localhost",
        "examplebank.localdomain",
        "jetson.internal",
        "router.home.arpa",
        "home.arpa",
    ):
        setup.add_candidate(name, score=0.9)
    setup.add_candidate("examplebank-local.test", score=0.5)

    setup.job.run(last_success_at=None)

    assert setup.queued_names() == ["examplebank-local.test"]


def test_never_lets_more_jobs_wait_than_one_batch_takes() -> None:
    setup = _Setup()
    for number in range(40):
        setup.add_candidate(f"examplebank-{number:02d}.test", score=number / 50)
    setup.capture_queue.unreadable_job_count = 3

    outcome = setup.job.run(last_success_at=None)

    assert outcome.item_count == MAX_PENDING_CAPTURES - 3 == 27
    assert setup.queued_names()[0] == "examplebank-39.test"
    assert setup.capture_queue.count_pending_jobs() == MAX_PENDING_CAPTURES


def test_queues_nothing_while_the_queue_is_full() -> None:
    setup = _Setup()
    setup.add_candidate("examplebank-high.test", score=0.9)
    setup.capture_queue.unreadable_job_count = MAX_PENDING_CAPTURES

    outcome = setup.job.run(last_success_at=None)

    assert setup.capture_queue.queued == []
    assert (outcome.item_count, outcome.message) == (0, "30 already waiting for the sandbox")


def test_queues_nothing_without_candidates() -> None:
    setup = _Setup()

    outcome = setup.job.run(last_success_at=None)

    assert (outcome.item_count, outcome.message) == (0, "0 queued, 0 waiting for the sandbox")
