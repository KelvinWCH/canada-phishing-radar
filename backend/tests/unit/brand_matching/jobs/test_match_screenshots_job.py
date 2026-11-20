from dataclasses import replace
from datetime import timedelta

from phishing_radar.brand_matching.jobs.match_screenshots_job import (
    MATCH_SCREENSHOTS_JOB_NAME,
    MAX_CHECKS_PER_RUN,
    MAX_MAPS_PER_RUN,
    MatchScreenshotsJob,
    ScreenshotMatchingStores,
)
from phishing_radar.brand_matching.models.resemblance_map import ResemblanceMap
from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import CaptureId, PageRecord
from tests.examples.candidate_examples import make_candidate
from tests.fakes.fake_capture_queue import FakeCaptureQueue
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_screenshot_brand_matcher import (
    FAKE_MAP_DROPS,
    UNMATCHED_SIMILARITY,
    FakeScreenshotBrandMatcher,
)
from tests.fakes.in_memory_record_store import InMemoryRecordStore
from tests.fakes.visual_closeness_examples import closeness_at

NOW = FakeClock().now()
CANDIDATE = make_candidate("examplebank-login.test", last_seen_at=NOW)
LOOKS_LIKE_EXAMPLE_BANK = closeness_at(0.83)
ALMOST_EXAMPLE_BANK = closeness_at(0.72)
VERSION = "clip-b32-000000000001"


class _Setup:
    def __init__(self, *, matcher_version: str | None = VERSION) -> None:
        self.clock = FakeClock()
        self.capture_queue = FakeCaptureQueue()
        self.matcher = FakeScreenshotBrandMatcher(matcher_version)
        self.pages = InMemoryRecordStore[PageRecord](lambda record: record.captured_at)
        self.checks = InMemoryRecordStore[VisualBrandCheck](lambda record: record.checked_at)
        self.job = MatchScreenshotsJob(
            stores=ScreenshotMatchingStores(pages=self.pages, checks=self.checks),
            capture_queue=self.capture_queue,
            matcher=self.matcher,
            clock=self.clock,
        )

    def add_sandbox_page(
        self, number: int, *, minutes_ago: int = 0, has_screenshot: bool = True
    ) -> CaptureId:
        capture_id = CaptureId(f"{number:016x}")
        self.pages.save(
            [
                PageRecord(
                    candidate_id=CANDIDATE.candidate_id,
                    captured_at=NOW - timedelta(minutes=minutes_ago),
                    title="Sign in",
                    final_url=None,
                    has_login_form=True,
                    capture_id=capture_id,
                )
            ]
        )
        if has_screenshot:
            self.capture_queue.screenshot_by_capture_id[capture_id] = f"png {number}".encode()
        return capture_id


def _map_for(check: VisualBrandCheck) -> ResemblanceMap:
    closest = check.closeness.closest
    return ResemblanceMap(
        brand_id=closest.brand_id,
        reference_source=closest.reference_source,
        column_count=2,
        row_count=1,
        similarity_drops=FAKE_MAP_DROPS,
    )


def test_each_screenshot_gets_a_check_with_how_close_it_came_to_each_brand() -> None:
    setup = _Setup()
    plain = setup.add_sandbox_page(2)

    outcome = setup.job.run(last_success_at=None)

    assert setup.job.name == MATCH_SCREENSHOTS_JOB_NAME == "match-screenshots"
    assert setup.matcher.compare_calls == [[b"png 2"]]
    assert setup.checks.find_all() == [
        VisualBrandCheck(
            capture_id=plain,
            candidate_id=CANDIDATE.candidate_id,
            checked_at=NOW,
            matcher_version=VERSION,
            closeness=closeness_at(UNMATCHED_SIMILARITY),
        )
    ]
    assert (outcome.item_count, outcome.message) == (
        1,
        "1 screenshots checked, 0 look like a brand, 0 mapped; 0 unreadable, 0 left for later",
    )


def test_a_screenshot_within_reach_of_a_match_is_mapped_in_the_same_run() -> None:
    setup = _Setup()
    branded = setup.add_sandbox_page(1, minutes_ago=5)
    setup.add_sandbox_page(2)
    setup.matcher.closeness_by_screenshot[b"png 1"] = LOOKS_LIKE_EXAMPLE_BANK

    outcome = setup.job.run(last_success_at=None)

    assert setup.matcher.compare_calls == [[b"png 2", b"png 1"]]
    assert setup.matcher.mapped_screenshots == [b"png 1"]
    mapped = next(check for check in setup.checks.find_all() if check.capture_id == branded)
    assert mapped.visual_brand_match is not None
    assert mapped.resemblance_map == _map_for(mapped)
    assert len(setup.checks.find_all()) == 2
    assert (
        outcome.message
        == "2 screenshots checked, 1 look like a brand, 1 mapped; 0 unreadable, 0 left for later"
    )


def test_screenshots_far_from_every_brand_are_not_mapped() -> None:
    setup = _Setup()
    setup.add_sandbox_page(1)
    setup.matcher.closeness_by_screenshot[b"png 1"] = closeness_at(0.69)

    setup.job.run(last_success_at=None)

    assert setup.matcher.mapped_screenshots == []


def test_maps_go_to_matches_first_then_the_closest_a_few_a_run() -> None:
    setup = _Setup()
    similarity_by_number = {1: 0.71, 2: 0.80, 3: 0.74, 4: 0.73, 5: 0.72}
    for number, similarity in similarity_by_number.items():
        setup.add_sandbox_page(number, minutes_ago=number)
        setup.matcher.closeness_by_screenshot[f"png {number}".encode()] = closeness_at(similarity)

    first = setup.job.run(last_success_at=None)
    second = setup.job.run(last_success_at=NOW)

    assert MAX_MAPS_PER_RUN == 3
    assert setup.matcher.mapped_screenshots == [b"png 2", b"png 3", b"png 4", b"png 5", b"png 1"]
    assert (
        first.message
        == "5 screenshots checked, 1 look like a brand, 3 mapped; 0 unreadable, 0 left for later"
    )
    assert (second.item_count, second.message) == (
        0,
        "0 screenshots checked, 0 look like a brand, 2 mapped; 0 unreadable, 0 left for later",
    )


def test_a_mapped_check_is_saved_again_and_the_newest_check_carries_the_map() -> None:
    setup = _Setup()
    capture_id = setup.add_sandbox_page(1)
    unmapped = VisualBrandCheck(
        capture_id=capture_id,
        candidate_id=CANDIDATE.candidate_id,
        checked_at=NOW - timedelta(hours=1),
        matcher_version=VERSION,
        closeness=ALMOST_EXAMPLE_BANK,
    )
    setup.checks.save([unmapped])

    setup.job.run(last_success_at=None)
    setup.job.run(last_success_at=NOW)

    assert setup.matcher.compare_calls == []
    assert setup.checks.find_all() == [
        unmapped,
        replace(unmapped, checked_at=NOW, resemblance_map=_map_for(unmapped)),
    ]
    assert setup.matcher.mapped_screenshots == [b"png 1"]


def test_a_screenshot_is_checked_once_per_matcher_version() -> None:
    setup = _Setup()
    setup.add_sandbox_page(1)
    setup.job.run(last_success_at=None)

    unchanged = setup.job.run(last_success_at=NOW)
    setup.matcher.matcher_version = "clip-b32-000000000002"
    after_new_references = setup.job.run(last_success_at=NOW)

    assert unchanged.item_count == 0
    assert setup.matcher.compare_calls == [[b"png 1"], [b"png 1"]]
    assert after_new_references.item_count == 1
    assert [check.matcher_version for check in setup.checks.find_all()] == [VERSION, "clip-b32-000000000002"]


def test_with_matching_off_the_job_does_nothing_and_says_so() -> None:
    setup = _Setup(matcher_version=None)
    setup.add_sandbox_page(1)

    outcome = setup.job.run(last_success_at=None)

    assert setup.checks.find_all() == []
    assert (outcome.item_count, outcome.message) == (0, "brand matching is off: no CLIP model is installed")


def test_pages_without_a_sandbox_screenshot_are_left_out() -> None:
    setup = _Setup()
    setup.pages.save(
        [
            PageRecord(
                candidate_id=CANDIDATE.candidate_id,
                captured_at=NOW,
                title="Sign in",
                final_url=None,
                has_login_form=True,
                urlscan_result_url=Url.parse(
                    "https://urlscan.io/result/0b9e6f43-7a51-4c2e-9d3a-2f6f0f1e8a11/"
                ),
            )
        ]
    )

    outcome = setup.job.run(last_success_at=None)

    assert outcome.item_count == 0
    assert setup.matcher.compare_calls == []


def test_an_unreadable_screenshot_is_tried_again_later_without_taking_a_place() -> None:
    setup = _Setup()
    missing = setup.add_sandbox_page(1, has_screenshot=False)
    for number in range(2, MAX_CHECKS_PER_RUN + 3):
        setup.add_sandbox_page(number, minutes_ago=number)

    first = setup.job.run(last_success_at=None)
    setup.capture_queue.screenshot_by_capture_id[missing] = b"png 1"
    second = setup.job.run(last_success_at=NOW)

    assert first.item_count == MAX_CHECKS_PER_RUN
    assert first.message == (
        f"{MAX_CHECKS_PER_RUN} screenshots checked, 0 look like a brand, 0 mapped; "
        "1 unreadable, 1 left for later"
    )
    assert setup.matcher.compare_calls[1] == [b"png 1", f"png {MAX_CHECKS_PER_RUN + 2}".encode()]
    assert second.item_count == 2


def test_a_screenshot_that_cannot_be_read_for_its_map_waits_for_a_later_run() -> None:
    setup = _Setup()
    capture_id = setup.add_sandbox_page(1, has_screenshot=False)
    unmapped = VisualBrandCheck(
        capture_id=capture_id,
        candidate_id=CANDIDATE.candidate_id,
        checked_at=NOW - timedelta(hours=1),
        matcher_version=VERSION,
        closeness=ALMOST_EXAMPLE_BANK,
    )
    setup.checks.save([unmapped])

    while_unreadable = setup.job.run(last_success_at=None)
    setup.capture_queue.screenshot_by_capture_id[capture_id] = b"png 1"
    once_readable = setup.job.run(last_success_at=NOW)

    assert while_unreadable.message == (
        "0 screenshots checked, 0 look like a brand, 0 mapped; 0 unreadable, 0 left for later"
    )
    assert once_readable.message == (
        "0 screenshots checked, 0 look like a brand, 1 mapped; 0 unreadable, 0 left for later"
    )
    assert setup.matcher.mapped_screenshots == [b"png 1"]


def test_the_same_capture_saved_twice_is_checked_once() -> None:
    setup = _Setup()
    setup.add_sandbox_page(1)
    setup.add_sandbox_page(1)

    outcome = setup.job.run(last_success_at=None)

    assert outcome.item_count == 1
