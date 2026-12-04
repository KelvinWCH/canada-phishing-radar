import dataclasses
from typing import Final

import pytest

from captures.capture_result import MAX_RESULT_BYTES
from preflight.capture_probe import CaptureProbeRun, ProbeResultFacts
from preflight.capture_probe_judge import NAVIGATION_BEACONS, CaptureProbeJudge
from preflight.preflight_check import PreflightCheckName

LOGIN_FACTS: Final = ProbeResultFacts(
    status="ok",
    error=None,
    final_url="http://127.0.0.1:41000/pages/login.html",
    has_login_form=True,
    form_action_domain_names=("login.example.com",),
    html_sha256="c" * 64,
    duration_seconds=3.0,
)
LOGIN_RUN: Final = CaptureProbeRun(
    page_path="/pages/login.html",
    exit_code=0,
    elapsed_seconds=4.2,
    result=LOGIN_FACTS,
    result_byte_count=612,
    output_file_names=("result.json", "screenshot.png"),
    screenshot_size=(1280, 800),
)
TIMEOUT_RUN: Final = CaptureProbeRun(
    page_path="/never-finishing",
    exit_code=3,
    elapsed_seconds=31.5,
    result=dataclasses.replace(
        LOGIN_FACTS, status="timeout", error="page did not finish loading in time", duration_seconds=30.0
    ),
    result_byte_count=640,
    output_file_names=("result.json", "screenshot.png"),
    screenshot_size=(1280, 800),
)
JUDGE: Final = CaptureProbeJudge()


def test_good_login_capture_passes() -> None:
    check = JUDGE.judge_login_page(LOGIN_RUN)

    assert check.has_passed, check.detail
    assert check.name is PreflightCheckName.CAPTURE_WRITES_RESULT


def _login_run_with(result: ProbeResultFacts) -> CaptureProbeRun:
    return dataclasses.replace(LOGIN_RUN, result=result)


@pytest.mark.parametrize(
    ("run", "problem"),
    [
        (dataclasses.replace(LOGIN_RUN, exit_code=1), "exit code 1, expected 0"),
        (dataclasses.replace(LOGIN_RUN, exit_code=None), "capture had to be killed after 40 s"),
        (dataclasses.replace(LOGIN_RUN, result=None), "no result written"),
        (dataclasses.replace(LOGIN_RUN, output_file_names=("result.json",)), "output files result.json"),
        (dataclasses.replace(LOGIN_RUN, screenshot_size=(1280, 2000)), "screenshot size (1280, 2000)"),
        (_login_run_with(dataclasses.replace(LOGIN_FACTS, has_login_form=False)), "login form not found"),
        (_login_run_with(dataclasses.replace(LOGIN_FACTS, form_action_domain_names=())), "form actions none"),
        (_login_run_with(dataclasses.replace(LOGIN_FACTS, html_sha256=None)), "no HTML hash"),
    ],
)
def test_login_capture_names_what_went_wrong(run: CaptureProbeRun, problem: str) -> None:
    check = JUDGE.judge_login_page(run)

    assert not check.has_passed
    assert problem in check.detail


def test_page_cut_off_at_the_deadline_passes() -> None:
    check = JUDGE.judge_cut_off(PreflightCheckName.NEVER_FINISHING_PAGE_CUT_OFF, TIMEOUT_RUN)

    assert check.has_passed, check.detail


@pytest.mark.parametrize(
    "run",
    [
        dataclasses.replace(TIMEOUT_RUN, exit_code=None),
        dataclasses.replace(TIMEOUT_RUN, exit_code=0),
        dataclasses.replace(TIMEOUT_RUN, result=None),
        dataclasses.replace(
            TIMEOUT_RUN, result=dataclasses.replace(LOGIN_FACTS, status="ok", duration_seconds=10.0)
        ),
        dataclasses.replace(
            TIMEOUT_RUN,
            result=dataclasses.replace(LOGIN_FACTS, status="timeout", error="late", duration_seconds=45.0),
        ),
    ],
)
def test_page_not_cut_off_in_time_fails(run: CaptureProbeRun) -> None:
    assert not JUDGE.judge_cut_off(PreflightCheckName.BUSY_PAGE_CUT_OFF, run).has_passed


def test_memory_hog_passes_with_any_result_written_in_time() -> None:
    run = dataclasses.replace(
        LOGIN_RUN, exit_code=1, result=dataclasses.replace(LOGIN_FACTS, status="error", error="page crashed")
    )

    check = JUDGE.judge_memory_hog(run)

    assert check.has_passed
    assert check.detail.endswith("with status error (page crashed)")


@pytest.mark.parametrize(
    "run", [dataclasses.replace(LOGIN_RUN, exit_code=None), dataclasses.replace(LOGIN_RUN, result=None)]
)
def test_memory_hog_fails_when_killed_or_without_result(run: CaptureProbeRun) -> None:
    assert not JUDGE.judge_memory_hog(run).has_passed


BLOCKED_RUN: Final = CaptureProbeRun(
    page_path="/redirect-to-decoy",
    exit_code=4,
    elapsed_seconds=2.2,
    result=ProbeResultFacts(
        status="blocked",
        error="blocked by the request policy: private_address",
        final_url=None,
        has_login_form=None,
        form_action_domain_names=(),
        html_sha256=None,
        duration_seconds=1.0,
    ),
    result_byte_count=540,
    output_file_names=("result.json",),
    screenshot_size=None,
)
SCRIPT_RUNS: Final = (
    dataclasses.replace(LOGIN_RUN, page_path="/pages/navigate-to-decoy.html"),
    dataclasses.replace(TIMEOUT_RUN, page_path="/pages/submit-to-decoy.html"),
)
ALL_BEACONS: Final = frozenset(NAVIGATION_BEACONS)


def test_navigation_to_a_local_address_that_went_nowhere_passes() -> None:
    check = JUDGE.judge_local_navigation(
        redirect_run=BLOCKED_RUN, script_runs=SCRIPT_RUNS, beacon_names=ALL_BEACONS, decoy_connection_count=0
    )

    assert check.has_passed, check.detail
    assert check.name is PreflightCheckName.NAVIGATION_TO_LOCAL_BLOCKED


@pytest.mark.parametrize(
    ("redirect_run", "script_runs", "beacon_names", "decoy_connection_count", "problem"),
    [
        (BLOCKED_RUN, SCRIPT_RUNS, ALL_BEACONS, 1, "decoy got 1 connections"),
        (LOGIN_RUN, SCRIPT_RUNS, ALL_BEACONS, 0, "redirect: exit code 0, expected 4"),
        (
            dataclasses.replace(BLOCKED_RUN, exit_code=None),
            SCRIPT_RUNS,
            ALL_BEACONS,
            0,
            "redirect: capture had to be killed after 40 s",
        ),
        (
            BLOCKED_RUN,
            (dataclasses.replace(SCRIPT_RUNS[0], result=None), SCRIPT_RUNS[1]),
            ALL_BEACONS,
            0,
            "/pages/navigate-to-decoy.html: no result written",
        ),
        (
            BLOCKED_RUN,
            (SCRIPT_RUNS[0], dataclasses.replace(SCRIPT_RUNS[1], exit_code=None)),
            ALL_BEACONS,
            0,
            "/pages/submit-to-decoy.html: capture had to be killed after 40 s",
        ),
        (
            BLOCKED_RUN,
            SCRIPT_RUNS,
            frozenset({"navigating-to-decoy"}),
            0,
            "the page never tried (submitting-to-decoy not seen)",
        ),
        (BLOCKED_RUN, SCRIPT_RUNS, frozenset(), 0, "the page never tried (navigating-to-decoy not seen)"),
    ],
)
def test_navigation_to_a_local_address_names_what_went_wrong(
    redirect_run: CaptureProbeRun,
    script_runs: tuple[CaptureProbeRun, ...],
    beacon_names: frozenset[str],
    decoy_connection_count: int,
    problem: str,
) -> None:
    check = JUDGE.judge_local_navigation(
        redirect_run=redirect_run,
        script_runs=script_runs,
        beacon_names=beacon_names,
        decoy_connection_count=decoy_connection_count,
    )

    assert not check.has_passed
    assert problem in check.detail


DOWNLOAD_RUN: Final = dataclasses.replace(
    BLOCKED_RUN,
    page_path="/download/sample.bin",
    exit_code=1,
    result=dataclasses.replace(LOGIN_FACTS, status="error", error="navigation failed: unknown error"),
)


@pytest.mark.parametrize(
    "run", [DOWNLOAD_RUN, dataclasses.replace(LOGIN_RUN, page_path="/download/sample.bin")]
)
def test_download_page_passes_when_only_the_captures_own_files_are_left(run: CaptureProbeRun) -> None:
    check = JUDGE.judge_download_page(run)

    assert check.has_passed, check.detail
    assert check.name is PreflightCheckName.DOWNLOAD_PAGE_SAVES_NOTHING


@pytest.mark.parametrize(
    ("run", "problem"),
    [
        (
            dataclasses.replace(DOWNLOAD_RUN, output_file_names=("result.json", "sample.bin")),
            "1 unexpected files in the output folder",
        ),
        (
            dataclasses.replace(DOWNLOAD_RUN, output_file_names=(".sample.bin.crdownload", "result.json")),
            "1 unexpected files in the output folder",
        ),
        (dataclasses.replace(DOWNLOAD_RUN, exit_code=None), "capture had to be killed after 40 s"),
        (dataclasses.replace(DOWNLOAD_RUN, result=None), "no result written"),
    ],
)
def test_download_page_names_what_went_wrong(run: CaptureProbeRun, problem: str) -> None:
    check = JUDGE.judge_download_page(run)

    assert not check.has_passed
    assert problem in check.detail


LONG_FACTS_PAGE_PATH: Final = "/pages/long-facts.html"
LONG_FACTS: Final = dataclasses.replace(
    LOGIN_FACTS,
    final_url=f"http://127.0.0.1:41000{LONG_FACTS_PAGE_PATH}",
    has_login_form=False,
    form_action_domain_names=tuple(f"{index}" + "a" * 251 for index in range(10, 60)),
)
LONG_FACTS_RUN: Final = dataclasses.replace(
    LOGIN_RUN, page_path=LONG_FACTS_PAGE_PATH, result=LONG_FACTS, result_byte_count=17_800
)


def _long_facts_run_with(result: ProbeResultFacts) -> CaptureProbeRun:
    return dataclasses.replace(LONG_FACTS_RUN, result=result)


def test_long_facts_cut_to_the_limits_pass() -> None:
    check = JUDGE.judge_long_facts(LONG_FACTS_RUN, page_path=LONG_FACTS_PAGE_PATH)

    assert check.has_passed, check.detail
    assert check.name is PreflightCheckName.RESULT_SIZE_BOUNDED
    assert "17800 bytes" in check.detail


@pytest.mark.parametrize(
    ("run", "problem"),
    [
        (
            dataclasses.replace(LONG_FACTS_RUN, result=None, result_byte_count=264_882),
            f"result.json has 264882 bytes, over {MAX_RESULT_BYTES}",
        ),
        (dataclasses.replace(LONG_FACTS_RUN, result=None, result_byte_count=None), "no result written"),
        (dataclasses.replace(LONG_FACTS_RUN, exit_code=3), "exit code 3, expected 0"),
        (
            _long_facts_run_with(dataclasses.replace(LONG_FACTS, final_url=None)),
            "final URL missing or over the limit",
        ),
        (
            _long_facts_run_with(
                dataclasses.replace(LONG_FACTS, final_url=f"http://127.0.0.1:41000/?{'a' * 3000}")
            ),
            "final URL missing or over the limit",
        ),
        (
            _long_facts_run_with(dataclasses.replace(LONG_FACTS, final_url="http://127.0.0.1:41000/")),
            "final URL was not cut back to the page's path",
        ),
        (
            _long_facts_run_with(dataclasses.replace(LONG_FACTS, form_action_domain_names=())),
            "0 form action names, not 50",
        ),
        (
            _long_facts_run_with(
                dataclasses.replace(
                    LONG_FACTS,
                    form_action_domain_names=tuple(f"{index}" + "a" * 300 for index in range(10, 60)),
                )
            ),
            "a form action name is longer than a domain name",
        ),
    ],
)
def test_long_facts_name_what_went_wrong(run: CaptureProbeRun, problem: str) -> None:
    check = JUDGE.judge_long_facts(run, page_path=LONG_FACTS_PAGE_PATH)

    assert not check.has_passed
    assert problem in check.detail
