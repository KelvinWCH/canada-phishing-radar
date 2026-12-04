from datetime import UTC, datetime, timedelta, timezone

import pytest

from captures.capture_errors import InvalidValueError
from captures.capture_id import CandidateId, CaptureId
from captures.capture_progress import CaptureProgress
from captures.capture_result import CaptureStatus
from captures.clock import format_utc_timestamp, is_utc
from tests.fakes import START


def test_to_result_reports_the_facts_gathered_so_far() -> None:
    progress = CaptureProgress(
        capture_id=CaptureId("0123456789abcdef"),
        candidate_id=CandidateId("a1b2c3d4e5f6"),
        requested_url="https://login.example.test/",
        started_at=START,
    )
    progress.screenshot_file = "screenshot.png"
    progress.title = "Maple Leaf Savings"

    result = progress.to_result(
        status=CaptureStatus.TIMEOUT, error="x" * 500, finished_at=START + timedelta(seconds=30)
    )

    assert result.status is CaptureStatus.TIMEOUT
    assert result.error == "x" * 200
    assert result.screenshot_file == "screenshot.png"
    assert result.title == "Maple Leaf Savings"
    assert result.html_sha256 is None
    assert result.perceptual_hash is None


def test_to_result_has_no_page_code_until_the_html_is_read() -> None:
    progress = CaptureProgress(capture_id=None, candidate_id=None, requested_url=None, started_at=START)

    result = progress.to_result(status=CaptureStatus.ERROR, error="invalid job", finished_at=START)

    assert result.page_code_signs is None
    assert result.loaded_from_domain_names == ()


def test_to_result_reports_the_page_code_signs_and_where_the_page_loaded_files_from() -> None:
    progress = CaptureProgress(
        capture_id=CaptureId("0123456789abcdef"),
        candidate_id=CandidateId("a1b2c3d4e5f6"),
        requested_url="https://login.example.test/",
        started_at=START,
    )
    progress.page_code_signs = ("sends_to_chat_app", "checks_for_automation")
    progress.loaded_from_domain_names = ("cdn.example.com", "fonts.example.test")

    result = progress.to_result(status=CaptureStatus.OK, error=None, finished_at=START + timedelta(seconds=5))

    assert result.page_code_signs == ("sends_to_chat_app", "checks_for_automation")
    assert result.loaded_from_domain_names == ("cdn.example.com", "fonts.example.test")


def test_to_result_never_finishes_before_it_started() -> None:
    progress = CaptureProgress(capture_id=None, candidate_id=None, requested_url=None, started_at=START)

    result = progress.to_result(
        status=CaptureStatus.ERROR, error="clock moved", finished_at=START - timedelta(seconds=5)
    )

    assert result.finished_at == START


def test_format_utc_timestamp_drops_fractions_and_ends_in_z() -> None:
    assert format_utc_timestamp(datetime(2026, 12, 9, 6, 0, 1, 999_999, tzinfo=UTC)) == "2026-12-09T06:00:01Z"


def test_format_utc_timestamp_refuses_other_time_zones() -> None:
    eastern = START.astimezone(timezone(timedelta(hours=-5)))

    assert not is_utc(eastern)
    with pytest.raises(InvalidValueError):
        format_utc_timestamp(eastern)
