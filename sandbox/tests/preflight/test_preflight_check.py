import json

import pytest

from captures.capture_errors import InvalidValueError
from preflight.preflight_check import MAX_DETAIL_LENGTH, PreflightCheck, PreflightCheckName, PreflightReport

PASSING = PreflightCheck.passing(PreflightCheckName.LOOPBACK_BLOCKED, "decoy got no connection")
FAILING = PreflightCheck.failing(
    PreflightCheckName.TUNNEL_CONTROL_OUT_OF_REACH, "unexpected mount at /control"
)


def test_report_passes_only_when_every_check_passed() -> None:
    assert PreflightReport((PASSING,)).has_passed
    assert not PreflightReport((PASSING, FAILING)).has_passed
    assert not PreflightReport(()).has_passed


def test_summary_is_one_json_line_in_the_agreed_shape() -> None:
    text = PreflightReport((PASSING, FAILING)).to_json_text()

    assert "\n" not in text
    assert json.loads(text) == {
        "passed": False,
        "checks": [
            {"name": "loopback_blocked", "passed": True, "detail": "decoy got no connection"},
            {
                "name": "tunnel_control_out_of_reach",
                "passed": False,
                "detail": "unexpected mount at /control",
            },
        ],
    }


def test_named_constructors_shorten_long_details() -> None:
    check = PreflightCheck.failing(PreflightCheckName.UDP_BLOCKED, "x" * 1000)

    assert len(check.detail) == MAX_DETAIL_LENGTH
    assert check.detail.endswith("...")


def test_a_check_with_an_over_long_detail_cannot_exist() -> None:
    with pytest.raises(InvalidValueError):
        PreflightCheck(name=PreflightCheckName.UDP_BLOCKED, has_passed=True, detail="x" * 1000)


def test_from_problems_lists_the_first_problems_and_counts_the_rest() -> None:
    problems = [f"problem {index}" for index in range(6)]

    check = PreflightCheck.from_problems(PreflightCheckName.POPUPS_BLOCKED, problems, "all good")

    assert not check.has_passed
    assert check.detail == "problem 0; problem 1; problem 2; problem 3; and 2 more"


def test_from_problems_passes_without_problems() -> None:
    check = PreflightCheck.from_problems(PreflightCheckName.POPUPS_BLOCKED, [], "all good")

    assert check.has_passed
    assert check.detail == "all good"
