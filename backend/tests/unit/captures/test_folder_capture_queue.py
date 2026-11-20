import json
import os
import stat
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest
from PIL import Image

from phishing_radar.candidates.models.candidate import CandidateId, candidate_id_for
from phishing_radar.captures.folder_capture_queue import FolderCaptureQueue, capture_id_for
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import CaptureId
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.evidence.models.site_builder import SiteBuilder
from phishing_radar.evidence.screenshot_image import ScreenshotImage
from tests.examples.sandbox_files import (
    RESULT_FILE_NAME,
    SCREENSHOT_FILE_NAME,
    encode_png,
    make_jpeg,
    make_png,
    page_code_result_fields,
    page_visit_result_fields,
    result_fields,
    write_result,
)
from tests.fakes.fake_clock import FakeClock

NAME: Final = DomainName("examplebank-login.test")
CANDIDATE_ID: Final = candidate_id_for(NAME)
OTHER_CANDIDATE_ID: Final = candidate_id_for(DomainName("examp1ebank.test"))
URL: Final = Url.parse("https://examplebank-login.test/secure/")
START: Final = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
SINCE: Final = datetime(2026, 12, 9, 0, 0, tzinfo=UTC)
CAPTURE_ID: Final = capture_id_for(CANDIDATE_ID, date(2026, 12, 9))
OTHER_CAPTURE_ID: Final = capture_id_for(OTHER_CANDIDATE_ID, date(2026, 12, 9))


class Setup:
    """A queue over two empty folders in a temporary directory, with a fake clock."""

    def __init__(self, root: Path, start: datetime = START) -> None:
        self.clock = FakeClock(start)
        self.queue_folder = root / "sandbox-queue"
        self.results_folder = root / "sandbox-results"
        self.outside_folder = root / "outside"
        self.outside_folder.mkdir()
        self.queue = FolderCaptureQueue(self.queue_folder, self.results_folder, self.clock)

    def write_ok_result(
        self, capture_id: str, candidate_id: CandidateId = CANDIDATE_ID, **changes: object
    ) -> Path:
        fields = result_fields(capture_id, candidate_id)
        fields.update(changes)
        return write_result(self.results_folder, capture_id, fields, screenshot=make_png())


@pytest.fixture
def setup(tmp_path: Path) -> Setup:
    return Setup(tmp_path)


def test_capture_ids_are_16_hex_characters_per_candidate_and_utc_day() -> None:
    today = capture_id_for(CANDIDATE_ID, date(2026, 12, 9))

    assert len(today) == 16
    assert int(today, 16) >= 0
    assert today == capture_id_for(CANDIDATE_ID, date(2026, 12, 9))
    assert today != capture_id_for(CANDIDATE_ID, date(2026, 12, 10))
    assert today != capture_id_for(OTHER_CANDIDATE_ID, date(2026, 12, 9))


def test_enqueue_writes_one_schema_1_job_file_atomically(setup: Setup) -> None:
    capture_id = setup.queue.enqueue(CANDIDATE_ID, URL)

    assert capture_id == CAPTURE_ID
    job_path = setup.queue_folder / f"{CAPTURE_ID}.json"
    assert json.loads(job_path.read_text(encoding="utf-8")) == {
        "schema_version": 1,
        "capture_id": CAPTURE_ID,
        "candidate_id": CANDIDATE_ID,
        "url": "https://examplebank-login.test/secure/",
        "queued_at": "2026-12-09T05:00:00Z",
    }
    assert list(setup.queue_folder.iterdir()) == [job_path]
    assert stat.S_IMODE(job_path.stat().st_mode) == 0o644


def test_enqueue_returns_none_while_todays_job_is_queued(setup: Setup) -> None:
    setup.queue.enqueue(CANDIDATE_ID, URL)
    setup.clock.advance(timedelta(hours=18).total_seconds())

    assert setup.queue.enqueue(CANDIDATE_ID, URL) is None
    assert setup.queue.enqueue(OTHER_CANDIDATE_ID, URL) is not None


def test_enqueue_returns_none_within_24_hours_of_yesterdays_job(tmp_path: Path) -> None:
    setup = Setup(tmp_path, datetime(2026, 12, 8, 23, 0, tzinfo=UTC))
    setup.queue.enqueue(CANDIDATE_ID, URL)
    setup.clock.advance(timedelta(hours=2).total_seconds())

    assert setup.queue.enqueue(CANDIDATE_ID, URL) is None


def test_enqueue_queues_again_once_the_last_job_is_a_day_old(setup: Setup) -> None:
    first = setup.queue.enqueue(CANDIDATE_ID, URL)
    setup.clock.advance(timedelta(hours=24).total_seconds())

    second = setup.queue.enqueue(CANDIDATE_ID, URL)

    assert second is not None
    assert second != first
    assert second == capture_id_for(CANDIDATE_ID, date(2026, 12, 10))


def test_enqueue_returns_none_when_a_recent_result_exists_after_the_job_was_taken(setup: Setup) -> None:
    yesterdays_capture_id = capture_id_for(CANDIDATE_ID, date(2026, 12, 8))
    setup.write_ok_result(
        yesterdays_capture_id, started_at="2026-12-08T23:29:40Z", finished_at="2026-12-08T23:30:00Z"
    )

    assert setup.queue.count_finished_since(SINCE - timedelta(days=1)) == 1
    assert setup.queue.enqueue(CANDIDATE_ID, URL) is None


def test_enqueue_queues_again_when_yesterdays_result_is_older_than_a_day(setup: Setup) -> None:
    yesterdays_capture_id = capture_id_for(CANDIDATE_ID, date(2026, 12, 8))
    setup.write_ok_result(
        yesterdays_capture_id, started_at="2026-12-08T04:00:00Z", finished_at="2026-12-08T04:00:30Z"
    )

    assert setup.queue.enqueue(CANDIDATE_ID, URL) == CAPTURE_ID


def test_enqueue_treats_unfinished_or_unreadable_captures_as_recent(setup: Setup) -> None:
    yesterdays_capture_id = capture_id_for(CANDIDATE_ID, date(2026, 12, 8))
    (setup.results_folder / yesterdays_capture_id).mkdir(parents=True)
    assert setup.queue.enqueue(CANDIDATE_ID, URL) is None

    other_yesterday = capture_id_for(OTHER_CANDIDATE_ID, date(2026, 12, 8))
    setup.queue_folder.mkdir(parents=True, exist_ok=True)
    (setup.queue_folder / f"{other_yesterday}.json").write_text("{not json", encoding="utf-8")
    assert setup.queue.enqueue(OTHER_CANDIDATE_ID, URL) is None


def test_enqueue_rejects_overlong_urls_and_malformed_candidate_ids(setup: Setup) -> None:
    with pytest.raises(InvalidValueError):
        setup.queue.enqueue(CANDIDATE_ID, Url.parse("https://examplebank-login.test/" + "a" * 2000))
    with pytest.raises(InvalidValueError):
        setup.queue.enqueue(CandidateId("../../etc"), URL)


def test_queued_jobs_are_pending_until_the_sandbox_removes_their_files(setup: Setup) -> None:
    assert setup.queue.count_pending_jobs() == 0
    assert setup.queue.find_pending_candidate_ids() == frozenset()

    capture_id = setup.queue.enqueue(CANDIDATE_ID, URL)
    setup.queue.enqueue(OTHER_CANDIDATE_ID, URL)

    assert setup.queue.count_pending_jobs() == 2
    assert setup.queue.find_pending_candidate_ids() == {CANDIDATE_ID, OTHER_CANDIDATE_ID}
    (setup.queue_folder / f"{capture_id}.json").unlink()
    assert setup.queue.count_pending_jobs() == 1
    assert setup.queue.find_pending_candidate_ids() == {OTHER_CANDIDATE_ID}


def test_unreadable_jobs_count_as_pending_but_name_no_candidate(setup: Setup) -> None:
    setup.queue_folder.mkdir(parents=True)
    (setup.queue_folder / "00000000000000aa.json").write_text("{not json", encoding="utf-8")
    mismatched = {
        "schema_version": 1,
        "capture_id": "00000000000000cc",
        "candidate_id": CANDIDATE_ID,
        "url": str(URL),
        "queued_at": "2026-12-09T05:00:00Z",
    }
    (setup.queue_folder / "00000000000000bb.json").write_text(json.dumps(mismatched), encoding="utf-8")
    bad_candidate = {**mismatched, "capture_id": "00000000000000dd", "candidate_id": "../../etc"}
    (setup.queue_folder / "00000000000000dd.json").write_text(json.dumps(bad_candidate), encoding="utf-8")
    (setup.queue_folder / "00000000000000ee.json").symlink_to(setup.outside_folder)

    assert setup.queue.count_pending_jobs() == 4
    assert setup.queue.find_pending_candidate_ids() == frozenset()


def test_temporary_and_foreign_files_in_the_queue_are_not_jobs(setup: Setup) -> None:
    setup.queue_folder.mkdir(parents=True)
    (setup.queue_folder / ".00000000000000aa.0123.tmp").write_text("{}", encoding="utf-8")
    (setup.queue_folder / "notes.json").write_text("{}", encoding="utf-8")
    (setup.queue_folder / "00000000000000AA.json").write_text("{}", encoding="utf-8")

    assert setup.queue.count_pending_jobs() == 0


def test_find_finished_pages_turns_an_ok_result_into_a_page_record(setup: Setup) -> None:
    setup.write_ok_result(CAPTURE_ID)

    (page,) = setup.queue.find_finished_pages(SINCE)

    assert page.candidate_id == CANDIDATE_ID
    assert page.captured_at == datetime(2026, 12, 9, 4, 0, 20, tzinfo=UTC)
    assert page.title == "Example Bank | Sign In"
    assert page.final_url == Url.parse("https://examplebank-login.test/secure/login")
    assert page.has_login_form is True
    assert page.form_action_domain_names == {DomainName("collect.example.net")}
    assert page.html_sha256 == "ab" * 32
    assert page.capture_id == CAPTURE_ID
    assert page.perceptual_hash == ScreenshotImage.parse(make_png()).perceptual_hash
    assert page.urlscan_result_url is None
    assert setup.queue.skipped_result_count == 0


def test_find_finished_page_codes_reads_what_a_schema_2_capture_found_in_the_page_code(setup: Setup) -> None:
    fields = page_code_result_fields(CAPTURE_ID, CANDIDATE_ID)
    write_result(setup.results_folder, CAPTURE_ID, fields, screenshot=make_png())

    (page,) = setup.queue.find_finished_pages(SINCE)
    (page_code,) = setup.queue.find_finished_page_codes(SINCE)

    assert (page_code.candidate_id, page_code.captured_at) == (page.candidate_id, page.captured_at)
    assert page_code.capture_id == CAPTURE_ID
    assert page_code.signs == frozenset({PageCodeSign.SENDS_TO_CHAT_APP, PageCodeSign.BLOCKS_RIGHT_CLICK})
    assert DomainName("cdn.example.net") in page_code.loaded_from_domain_names


def test_find_finished_page_codes_gives_none_for_schema_1_and_failed_captures(setup: Setup) -> None:
    setup.write_ok_result(CAPTURE_ID)
    failed = page_code_result_fields(OTHER_CAPTURE_ID, OTHER_CANDIDATE_ID)
    failed.update(status="error", error="net::ERR_NAME_NOT_RESOLVED")
    write_result(setup.results_folder, OTHER_CAPTURE_ID, failed)

    assert setup.queue.find_finished_page_codes(SINCE) == []
    assert len(setup.queue.find_finished_pages(SINCE)) == 1
    assert setup.queue.skipped_result_count == 0


def test_find_finished_page_visits_reads_how_a_schema_3_capture_reached_its_page(setup: Setup) -> None:
    write_result(
        setup.results_folder,
        CAPTURE_ID,
        page_visit_result_fields(CAPTURE_ID, CANDIDATE_ID),
        screenshot=make_png(),
    )

    (page,) = setup.queue.find_finished_pages(SINCE)
    (page_visit,) = setup.queue.find_finished_page_visits(SINCE)

    assert (page_visit.candidate_id, page_visit.captured_at) == (page.candidate_id, page.captured_at)
    assert page_visit.capture_id == CAPTURE_ID
    assert page_visit.redirect_steps is not None
    assert [step.domain_name for step in page_visit.redirect_steps] == [
        DomainName("www.examplebank-login.test"),
        DomainName("www.example.com"),
    ]
    assert page_visit.site_builders == frozenset({SiteBuilder.LOVABLE, SiteBuilder.WIX})


def test_find_finished_page_visits_gives_none_for_older_schemas_and_failed_captures(setup: Setup) -> None:
    write_result(setup.results_folder, CAPTURE_ID, page_code_result_fields(CAPTURE_ID, CANDIDATE_ID))
    failed = page_visit_result_fields(OTHER_CAPTURE_ID, OTHER_CANDIDATE_ID)
    failed.update(status="error", error="net::ERR_NAME_NOT_RESOLVED")
    write_result(setup.results_folder, OTHER_CAPTURE_ID, failed)

    assert setup.queue.find_finished_page_visits(SINCE) == []
    assert len(setup.queue.find_finished_page_codes(SINCE)) == 1
    assert setup.queue.skipped_result_count == 0


def test_find_finished_pages_keeps_the_sandbox_perceptual_hash_when_given(setup: Setup) -> None:
    setup.write_ok_result(CAPTURE_ID, perceptual_hash="0f0f0f0f0f0f0f0f")

    (page,) = setup.queue.find_finished_pages(SINCE)

    assert page.perceptual_hash == "0f0f0f0f0f0f0f0f"


def test_find_finished_pages_filters_by_status_and_time_and_sorts_oldest_first(setup: Setup) -> None:
    candidate_ids = [candidate_id_for(DomainName(f"examplebank-{index}.test")) for index in range(5)]
    ids = [capture_id_for(candidate_id, date(2026, 12, 9)) for candidate_id in candidate_ids[:4]]
    ids.append(capture_id_for(candidate_ids[4], date(2026, 12, 8)))
    setup.write_ok_result(ids[0], candidate_ids[0], finished_at="2026-12-09T04:30:00Z")
    setup.write_ok_result(ids[1], candidate_ids[1], status="timeout", finished_at="2026-12-09T04:10:00Z")
    setup.write_ok_result(ids[2], candidate_ids[2], status="error", error="net::ERR_NAME_NOT_RESOLVED")
    setup.write_ok_result(ids[3], candidate_ids[3], status="blocked", error="blocked by policy")
    setup.write_ok_result(
        ids[4], candidate_ids[4], started_at="2026-12-08T22:00:00Z", finished_at="2026-12-08T23:59:59Z"
    )

    pages = setup.queue.find_finished_pages(SINCE)

    assert [page.capture_id for page in pages] == [ids[1], ids[0]]
    assert setup.queue.skipped_result_count == 0
    assert setup.queue.count_finished_since(SINCE) == 4
    assert setup.queue.count_finished_since(SINCE - timedelta(days=1)) == 5


def test_find_finished_pages_does_not_open_folders_that_last_changed_before_since(setup: Setup) -> None:
    setup.write_ok_result(CAPTURE_ID)
    claims_a_recent_finish = setup.write_ok_result(OTHER_CAPTURE_ID, OTHER_CANDIDATE_ID)
    unreadable = capture_id_for(candidate_id_for(DomainName("examplebank-2.test")), date(2026, 12, 9))
    _write_raw(setup, unreadable, b"{this is not json")
    a_day_before_since = (SINCE - timedelta(days=1)).timestamp()
    for folder in (claims_a_recent_finish, setup.results_folder / unreadable):
        os.utime(folder, (a_day_before_since, a_day_before_since))

    pages = setup.queue.find_finished_pages(SINCE)

    assert [page.capture_id for page in pages] == [CAPTURE_ID]
    assert setup.queue.skipped_result_count == 0
    assert setup.queue.count_finished_since(SINCE) == 1
    assert setup.queue.count_finished_since(SINCE - timedelta(days=2)) == 2
    assert setup.queue.skipped_result_count == 1


def test_find_finished_pages_opens_a_folder_that_changed_within_the_margin_before_since(setup: Setup) -> None:
    capture_folder = setup.write_ok_result(CAPTURE_ID)
    half_an_hour_before_since = (SINCE - timedelta(minutes=30)).timestamp()
    os.utime(capture_folder, (half_an_hour_before_since, half_an_hour_before_since))

    assert [page.capture_id for page in setup.queue.find_finished_pages(SINCE)] == [CAPTURE_ID]


def test_find_finished_pages_returns_nothing_before_the_sandbox_has_written_anything(setup: Setup) -> None:
    assert setup.queue.find_finished_pages(SINCE) == []
    assert setup.queue.count_finished_since(SINCE) == 0


def test_find_finished_pages_requires_a_utc_time(setup: Setup) -> None:
    with pytest.raises(InvalidValueError):
        setup.queue.find_finished_pages(datetime(2026, 12, 9))  # noqa: DTZ001


def _write_raw(setup: Setup, capture_id: str, raw: bytes) -> None:
    folder = setup.results_folder / capture_id
    folder.mkdir(parents=True)
    (folder / RESULT_FILE_NAME).write_bytes(raw)


def _write_fields(setup: Setup, capture_id: str, **changes: object) -> None:
    fields = result_fields(capture_id, OTHER_CANDIDATE_ID)
    fields.update(changes)
    _write_raw(setup, capture_id, json.dumps(fields).encode())


def _hostile_bad_json(setup: Setup, capture_id: str) -> None:
    _write_raw(setup, capture_id, b"{this is not json")


def _hostile_extra_field(setup: Setup, capture_id: str) -> None:
    _write_fields(setup, capture_id, cookies=["session=1"])


def _hostile_wrong_types(setup: Setup, capture_id: str) -> None:
    _write_fields(setup, capture_id, has_login_form="yes", title=["Example Bank"])


def _hostile_path_trick(setup: Setup, capture_id: str) -> None:
    _write_fields(setup, capture_id, screenshot_file="../../../../home/user/.ssh/id_ed25519")


def _hostile_other_capture_id(setup: Setup, capture_id: str) -> None:
    fields = result_fields("fedcba9876543210", OTHER_CANDIDATE_ID)
    folder = setup.results_folder / capture_id
    folder.mkdir(parents=True)
    (folder / RESULT_FILE_NAME).write_text(json.dumps(fields), encoding="utf-8")


def _hostile_future_finish(setup: Setup, capture_id: str) -> None:
    _write_fields(setup, capture_id, finished_at="2030-01-01T00:00:00Z")


def _hostile_start_before_year_one(setup: Setup, capture_id: str) -> None:
    _write_fields(setup, capture_id, started_at="0001-01-01T00:00:00+01:00")


def _hostile_oversized_file(setup: Setup, capture_id: str) -> None:
    _write_raw(
        setup, capture_id, b" " * 70_000 + json.dumps(result_fields(capture_id, OTHER_CANDIDATE_ID)).encode()
    )


def _hostile_linked_file(setup: Setup, capture_id: str) -> None:
    target = setup.outside_folder / "result.json"
    target.write_text(json.dumps(result_fields(capture_id, OTHER_CANDIDATE_ID)), encoding="utf-8")
    folder = setup.results_folder / capture_id
    folder.mkdir(parents=True)
    (folder / RESULT_FILE_NAME).symlink_to(target)


def _hostile_linked_folder(setup: Setup, capture_id: str) -> None:
    target = setup.outside_folder / "capture"
    write_result(setup.outside_folder, "capture", result_fields(capture_id, OTHER_CANDIDATE_ID))
    setup.results_folder.mkdir(parents=True, exist_ok=True)
    (setup.results_folder / capture_id).symlink_to(target, target_is_directory=True)


def _hostile_fifo(setup: Setup, capture_id: str) -> None:
    folder = setup.results_folder / capture_id
    folder.mkdir(parents=True)
    os.mkfifo(folder / RESULT_FILE_NAME)


def _hostile_folder_as_file(setup: Setup, capture_id: str) -> None:
    folder = setup.results_folder / capture_id
    folder.mkdir(parents=True)
    (folder / RESULT_FILE_NAME).mkdir()


def _hostile_file_instead_of_folder(setup: Setup, capture_id: str) -> None:
    setup.results_folder.mkdir(parents=True, exist_ok=True)
    (setup.results_folder / capture_id).write_text("{}", encoding="utf-8")


def _hostile_other_candidate(setup: Setup, capture_id: str) -> None:
    _write_fields(setup, capture_id, candidate_id=CANDIDATE_ID)


def _hostile_job_older_than_the_wait_limit(setup: Setup, capture_id: str) -> None:
    _write_fields(setup, capture_id, started_at="2026-12-24T04:00:00Z", finished_at="2026-12-24T04:00:20Z")


@pytest.mark.parametrize(
    "write_hostile_result",
    [
        _hostile_bad_json,
        _hostile_extra_field,
        _hostile_wrong_types,
        _hostile_path_trick,
        _hostile_other_capture_id,
        _hostile_future_finish,
        _hostile_start_before_year_one,
        _hostile_oversized_file,
        _hostile_linked_file,
        _hostile_linked_folder,
        _hostile_fifo,
        _hostile_folder_as_file,
        _hostile_file_instead_of_folder,
        _hostile_other_candidate,
        _hostile_job_older_than_the_wait_limit,
    ],
)
def test_find_finished_pages_skips_and_counts_hostile_results(
    tmp_path: Path, write_hostile_result: Callable[[Setup, str], None]
) -> None:
    setup = Setup(tmp_path, datetime(2026, 12, 25, tzinfo=UTC))
    setup.write_ok_result(CAPTURE_ID)
    write_hostile_result(setup, OTHER_CAPTURE_ID)

    pages = setup.queue.find_finished_pages(SINCE)

    assert [page.capture_id for page in pages] == [CAPTURE_ID]
    assert setup.queue.skipped_result_count == 1
    assert setup.queue.find_finished_page_codes(SINCE) == []
    assert setup.queue.count_finished_since(SINCE) == 1


def test_a_result_naming_another_candidate_gives_no_page_and_no_page_code(setup: Setup) -> None:
    write_result(
        setup.results_folder,
        CAPTURE_ID,
        page_code_result_fields(CAPTURE_ID, OTHER_CANDIDATE_ID),
        screenshot=make_png(),
    )

    assert setup.queue.find_finished_pages(SINCE) == []
    assert setup.queue.find_finished_page_codes(SINCE) == []
    assert setup.queue.skipped_result_count == 1


def test_a_result_whose_job_waited_days_in_the_queue_is_still_read(setup: Setup) -> None:
    queued_three_days_earlier = capture_id_for(CANDIDATE_ID, date(2026, 12, 6))
    write_result(
        setup.results_folder,
        queued_three_days_earlier,
        page_code_result_fields(queued_three_days_earlier, CANDIDATE_ID),
        screenshot=make_png(),
    )

    (page,) = setup.queue.find_finished_pages(SINCE)
    (page_code,) = setup.queue.find_finished_page_codes(SINCE)

    assert (page.candidate_id, page.capture_id) == (CANDIDATE_ID, queued_three_days_earlier)
    assert page_code.capture_id == queued_three_days_earlier
    assert setup.queue.skipped_result_count == 0


def test_find_finished_pages_ignores_names_that_arent_capture_ids(setup: Setup) -> None:
    for name in [".tmp-0123", "README", "0123456789ABCDEF", "0123456789abcde"]:
        write_result(setup.results_folder, name, result_fields("0123456789abcdef", CANDIDATE_ID))

    assert setup.queue.find_finished_pages(SINCE) == []
    assert setup.queue.skipped_result_count == 0


def _screenshot_not_png(capture_folder: Path) -> None:
    (capture_folder / SCREENSHOT_FILE_NAME).write_bytes(make_jpeg())


def _screenshot_too_wide(capture_folder: Path) -> None:
    (capture_folder / SCREENSHOT_FILE_NAME).write_bytes(make_png(1281, 800))


def _screenshot_over_5_mb(capture_folder: Path) -> None:
    (capture_folder / SCREENSHOT_FILE_NAME).write_bytes(make_png() + b"\x00" * 5_000_000)


def _screenshot_linked(capture_folder: Path) -> None:
    target = capture_folder.parent.parent / "outside" / "real.png"
    target.write_bytes(make_png())
    (capture_folder / SCREENSHOT_FILE_NAME).unlink()
    (capture_folder / SCREENSHOT_FILE_NAME).symlink_to(target)


def _screenshot_missing(capture_folder: Path) -> None:
    (capture_folder / SCREENSHOT_FILE_NAME).unlink()


def _screenshot_truncated(capture_folder: Path) -> None:
    (capture_folder / SCREENSHOT_FILE_NAME).write_bytes(make_png()[:300])


@pytest.mark.parametrize(
    "spoil_screenshot",
    [
        _screenshot_not_png,
        _screenshot_too_wide,
        _screenshot_over_5_mb,
        _screenshot_linked,
        _screenshot_missing,
        _screenshot_truncated,
    ],
)
def test_find_finished_pages_keeps_the_page_but_drops_a_bad_screenshot(
    setup: Setup, spoil_screenshot: Callable[[Path], None]
) -> None:
    spoil_screenshot(setup.write_ok_result(CAPTURE_ID))

    (page,) = setup.queue.find_finished_pages(SINCE)

    assert page.capture_id is None
    assert page.perceptual_hash is None
    assert page.title == "Example Bank | Sign In"
    assert setup.queue.find_screenshot_path(CAPTURE_ID) is None
    assert setup.queue.read_screenshot(CAPTURE_ID) is None


def test_find_finished_pages_ignores_a_screenshot_the_result_doesnt_claim(setup: Setup) -> None:
    setup.write_ok_result(CAPTURE_ID, screenshot_file=None)

    (page,) = setup.queue.find_finished_pages(SINCE)

    assert page.capture_id is None


def test_screenshot_access_returns_checked_files_only(setup: Setup) -> None:
    capture_folder = setup.write_ok_result(CAPTURE_ID)

    assert setup.queue.find_screenshot_path(CAPTURE_ID) == capture_folder / SCREENSHOT_FILE_NAME
    assert setup.queue.read_screenshot(CAPTURE_ID) == ScreenshotImage.parse(make_png()).encode_pixels_only()
    assert setup.queue.read_screenshot(CaptureId("ffffffffffffffff")) is None


def test_read_screenshot_reads_the_published_copy_once_the_capture_folder_is_gone(tmp_path: Path) -> None:
    results_folder = tmp_path / "sandbox-results"
    published_folder = tmp_path / "screenshots"
    published_folder.mkdir()
    queue = FolderCaptureQueue(
        tmp_path / "sandbox-queue",
        results_folder,
        FakeClock(START),
        published_screenshots_folder=published_folder,
    )
    (published_folder / f"{CAPTURE_ID}.png").write_bytes(make_png())
    (published_folder / f"{OTHER_CAPTURE_ID}.png").write_bytes(make_png(shade=90))
    (results_folder / OTHER_CAPTURE_ID).mkdir(parents=True)
    not_a_png = CaptureId("00000000000000aa")
    (published_folder / f"{not_a_png}.png").write_bytes(make_jpeg())
    linked = CaptureId("00000000000000bb")
    (published_folder / f"{linked}.png").symlink_to(published_folder / f"{CAPTURE_ID}.png")

    assert queue.read_screenshot(CAPTURE_ID) == ScreenshotImage.parse(make_png()).encode_pixels_only()
    assert queue.read_screenshot(OTHER_CAPTURE_ID) is None
    assert queue.read_screenshot(not_a_png) is None
    assert queue.read_screenshot(linked) is None
    assert queue.read_screenshot(CaptureId("00000000000000cc")) is None


def test_read_screenshot_without_a_published_folder_gives_none_once_the_capture_folder_is_gone(
    setup: Setup,
) -> None:
    assert setup.queue.read_screenshot(CAPTURE_ID) is None


@pytest.mark.parametrize("capture_id", ["../../etc/passwd", "../outside/real", "0123456789ABCDEF", ""])
def test_screenshot_access_rejects_capture_ids_that_could_leave_the_results_folder(
    setup: Setup, capture_id: str
) -> None:
    with pytest.raises(InvalidValueError):
        setup.queue.read_screenshot(CaptureId(capture_id))
    with pytest.raises(InvalidValueError):
        setup.queue.find_screenshot_path(CaptureId(capture_id))


def test_find_finished_pages_reads_screenshots_in_any_png_color_mode(setup: Setup) -> None:
    capture_folder = setup.write_ok_result(CAPTURE_ID)
    (capture_folder / SCREENSHOT_FILE_NAME).write_bytes(encode_png(Image.new("P", (200, 100))))

    (page,) = setup.queue.find_finished_pages(SINCE)

    assert page.capture_id == CAPTURE_ID
