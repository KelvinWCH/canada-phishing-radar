from datetime import UTC, datetime, timedelta

from phishing_radar.captures.jobs.collect_captures_job import COLLECT_CAPTURES_JOB_NAME, CollectCapturesJob
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import CaptureId, PageCodeRecord, PageRecord, PageVisitRecord
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.evidence.models.redirect_step import RedirectMethod, RedirectStep
from phishing_radar.evidence.models.site_builder import SiteBuilder
from tests.examples.candidate_examples import make_candidate
from tests.fakes.fake_capture_queue import FakeCaptureQueue
from tests.fakes.fake_clock import FakeClock
from tests.fakes.in_memory_record_store import InMemoryRecordStore

NOW = FakeClock().now()
CANDIDATE = make_candidate("examplebank-login.test", last_seen_at=NOW)
OTHER_CANDIDATE = make_candidate("examplebank-pay.test", last_seen_at=NOW)


class _Setup:
    def __init__(self) -> None:
        self.capture_queue = FakeCaptureQueue()
        self.pages = InMemoryRecordStore[PageRecord](lambda record: record.captured_at)
        self.page_codes = InMemoryRecordStore[PageCodeRecord](lambda record: record.captured_at)
        self.page_visits = InMemoryRecordStore[PageVisitRecord](lambda record: record.captured_at)
        self.job = CollectCapturesJob(
            capture_queue=self.capture_queue,
            pages=self.pages,
            page_codes=self.page_codes,
            page_visits=self.page_visits,
        )


def _sandbox_page(captured_at: datetime, *, other: bool = False, title: str = "Sign in") -> PageRecord:
    return PageRecord(
        candidate_id=(OTHER_CANDIDATE if other else CANDIDATE).candidate_id,
        captured_at=captured_at,
        title=title,
        final_url=None,
        has_login_form=True,
        capture_id=CaptureId("00000000000000aa"),
    )


def _page_code(captured_at: datetime, *, other: bool = False) -> PageCodeRecord:
    return PageCodeRecord(
        candidate_id=(OTHER_CANDIDATE if other else CANDIDATE).candidate_id,
        capture_id=CaptureId("00000000000000aa"),
        captured_at=captured_at,
        signs=frozenset({PageCodeSign.BLOCKS_RIGHT_CLICK}),
        loaded_from_domain_names=frozenset({DomainName("cdn.example.com")}),
    )


def test_the_first_run_saves_every_finished_capture() -> None:
    setup = _Setup()
    pages = [_sandbox_page(NOW - timedelta(days=40)), _sandbox_page(NOW, other=True)]
    setup.capture_queue.finished_pages = pages

    outcome = setup.job.run(last_success_at=None)

    assert setup.job.name == COLLECT_CAPTURES_JOB_NAME == "collect-captures"
    assert setup.capture_queue.pages_asked_since == [datetime(1970, 1, 1, tzinfo=UTC)]
    assert setup.pages.find_all() == pages
    assert (outcome.item_count, outcome.message) == (
        2,
        "2 new sandbox pages of 2 finished captures read, 0 with their code, 0 with their redirects",
    )


def test_later_runs_read_from_an_hour_before_the_last_success_and_save_each_page_once() -> None:
    setup = _Setup()
    last_success_at = NOW - timedelta(minutes=15)
    already_saved = _sandbox_page(last_success_at - timedelta(minutes=30))
    new_page = _sandbox_page(last_success_at + timedelta(minutes=5), other=True)
    setup.pages.save([already_saved])
    setup.capture_queue.finished_pages = [already_saved, new_page]

    outcome = setup.job.run(last_success_at=last_success_at)

    assert setup.capture_queue.pages_asked_since == [last_success_at - timedelta(hours=1)]
    assert setup.pages.find_all() == [already_saved, new_page]
    assert outcome.item_count == 1


def test_running_twice_saves_nothing_new() -> None:
    setup = _Setup()
    setup.capture_queue.finished_pages = [_sandbox_page(NOW)]

    setup.job.run(last_success_at=None)
    outcome = setup.job.run(last_success_at=NOW)

    assert len(setup.pages.find_all()) == 1
    assert outcome.item_count == 0


def test_a_urlscan_page_at_the_same_moment_doesnt_stop_the_sandbox_page_from_being_saved() -> None:
    setup = _Setup()
    urlscan_page = PageRecord(
        candidate_id=CANDIDATE.candidate_id,
        captured_at=NOW,
        title="urlscan",
        final_url=None,
        has_login_form=None,
        urlscan_result_url=Url.parse("https://urlscan.io/result/00000000-0000-4000-8000-000000000001/"),
    )
    sandbox_page = _sandbox_page(NOW)
    setup.pages.save([urlscan_page])
    setup.capture_queue.finished_pages = [sandbox_page]

    outcome = setup.job.run(last_success_at=None)

    assert outcome.item_count == 1
    assert setup.pages.find_all() == [urlscan_page, sandbox_page]


def test_nothing_finished_saves_nothing() -> None:
    setup = _Setup()

    outcome = setup.job.run(last_success_at=None)

    assert setup.pages.find_all() == []
    assert (outcome.item_count, outcome.message) == (
        0,
        "0 new sandbox pages of 0 finished captures read, 0 with their code, 0 with their redirects",
    )


def _page_visit(captured_at: datetime, *, other: bool = False) -> PageVisitRecord:
    return PageVisitRecord(
        candidate_id=(OTHER_CANDIDATE if other else CANDIDATE).candidate_id,
        capture_id=CaptureId("00000000000000aa"),
        captured_at=captured_at,
        redirect_steps=(
            RedirectStep(
                domain_name=DomainName("www.example.com"), method=RedirectMethod.HTTP, http_status=301
            ),
        ),
        site_builders=frozenset({SiteBuilder.LOVABLE}),
    )


def test_page_visit_records_are_saved_beside_their_pages_and_each_only_once() -> None:
    setup = _Setup()
    last_success_at = NOW - timedelta(minutes=15)
    already_saved = _page_visit(last_success_at - timedelta(minutes=30))
    new_page_visit = _page_visit(last_success_at + timedelta(minutes=5), other=True)
    setup.page_visits.save([already_saved])
    setup.capture_queue.finished_pages = [_sandbox_page(new_page_visit.captured_at, other=True)]
    setup.capture_queue.finished_page_visits = [already_saved, new_page_visit]

    outcome = setup.job.run(last_success_at=last_success_at)
    second_outcome = setup.job.run(last_success_at=last_success_at)

    assert setup.page_visits.find_all() == [already_saved, new_page_visit]
    assert (
        outcome.message
        == "1 new sandbox pages of 1 finished captures read, 0 with their code, 1 with their redirects"
    )
    assert second_outcome.message == (
        "0 new sandbox pages of 1 finished captures read, 0 with their code, 0 with their redirects"
    )


def test_page_code_records_are_saved_beside_their_pages_and_each_only_once() -> None:
    setup = _Setup()
    last_success_at = NOW - timedelta(minutes=15)
    already_saved = _page_code(last_success_at - timedelta(minutes=30))
    new_page_code = _page_code(last_success_at + timedelta(minutes=5), other=True)
    setup.page_codes.save([already_saved])
    setup.capture_queue.finished_pages = [_sandbox_page(new_page_code.captured_at, other=True)]
    setup.capture_queue.finished_page_codes = [already_saved, new_page_code]

    outcome = setup.job.run(last_success_at=last_success_at)
    second_outcome = setup.job.run(last_success_at=last_success_at)

    assert setup.page_codes.find_all() == [already_saved, new_page_code]
    assert (
        outcome.message
        == "1 new sandbox pages of 1 finished captures read, 1 with their code, 0 with their redirects"
    )
    assert (
        second_outcome.message
        == "0 new sandbox pages of 1 finished captures read, 0 with their code, 0 with their redirects"
    )
