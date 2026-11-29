from datetime import UTC, datetime

import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.vpn.models.preflight_report import MAX_DETAIL_LENGTH, PreflightCheck, PreflightReport

CHECKED_AT = datetime(2026, 12, 9, 13, 30, tzinfo=UTC)


def check(name: str, *, passed: bool) -> PreflightCheck:
    return PreflightCheck(name=name, passed=passed, detail=None)


def test_a_report_passes_when_every_check_passed() -> None:
    report = PreflightReport(
        checked_at=CHECKED_AT, checks=(check("Tunnel up", passed=True), check("Kill switch", passed=True))
    )

    assert report.passed


def test_one_failed_check_fails_the_report() -> None:
    report = PreflightReport(
        checked_at=CHECKED_AT, checks=(check("Tunnel up", passed=True), check("Kill switch", passed=False))
    )

    assert not report.passed


def test_a_report_without_checks_fails_closed() -> None:
    assert not PreflightReport(checked_at=CHECKED_AT, checks=()).passed


def test_a_report_needs_a_utc_time() -> None:
    with pytest.raises(InvalidValueError):
        PreflightReport(checked_at=CHECKED_AT.replace(tzinfo=None), checks=())


@pytest.mark.parametrize("name", ["", "   "])
def test_a_check_needs_a_name(name: str) -> None:
    with pytest.raises(InvalidValueError):
        PreflightCheck(name=name, passed=True, detail=None)


def test_a_check_detail_has_a_length_limit() -> None:
    assert PreflightCheck(name="DNS", passed=True, detail="x" * MAX_DETAIL_LENGTH).detail is not None

    with pytest.raises(InvalidValueError):
        PreflightCheck(name="DNS", passed=True, detail="x" * (MAX_DETAIL_LENGTH + 1))
