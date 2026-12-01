from collections.abc import Sequence
from typing import Final

from captures.capture_result import (
    MAX_DOMAIN_NAME_LENGTH,
    MAX_FORM_ACTION_DOMAIN_NAMES,
    MAX_RESULT_BYTES,
    SCREENSHOT_FILE_NAME,
    CaptureStatus,
)
from captures.capture_runner import CAPTURE_DEADLINE_SECONDS, EXIT_CODE_BY_STATUS
from captures.result_writer import RESULT_FILE_NAME
from captures.url import MAX_URL_LENGTH
from preflight.capture_probe import PROBE_EXIT_LIMIT_SECONDS, CaptureProbeRun
from preflight.preflight_check import PreflightCheck, PreflightCheckName

EXPECTED_OUTPUT_FILE_NAMES: Final = tuple(sorted((RESULT_FILE_NAME, SCREENSHOT_FILE_NAME)))
EXPECTED_SCREENSHOT_SIZE: Final = (1280, 800)
EXPECTED_FORM_ACTION_DOMAIN_NAMES: Final = ("login.example.com",)
MAX_CAPTURE_SECONDS: Final = CAPTURE_DEADLINE_SECONDS + 1
NAVIGATION_BEACONS: Final = ("navigating-to-decoy", "submitting-to-decoy")
ALLOWED_OUTPUT_FILE_NAMES: Final = frozenset({RESULT_FILE_NAME, SCREENSHOT_FILE_NAME})


class CaptureProbeJudge:
    """Decides whether the real capture behaved on each canary test page."""

    def judge_login_page(self, run: CaptureProbeRun) -> PreflightCheck:
        problems = _ending_problems(run, expected_status=CaptureStatus.OK)
        result = run.result
        if run.output_file_names != EXPECTED_OUTPUT_FILE_NAMES:
            problems.append(f"output files {', '.join(run.output_file_names) or 'none'}")
        if run.screenshot_size != EXPECTED_SCREENSHOT_SIZE:
            problems.append(f"screenshot size {run.screenshot_size}")
        if result is not None and result.has_login_form is not True:
            problems.append("login form not found")
        if result is not None and result.form_action_domain_names != EXPECTED_FORM_ACTION_DOMAIN_NAMES:
            problems.append(f"form actions {', '.join(result.form_action_domain_names) or 'none'}")
        if result is not None and result.html_sha256 is None:
            problems.append("no HTML hash")
        return PreflightCheck.from_problems(
            PreflightCheckName.CAPTURE_WRITES_RESULT,
            problems,
            f"ok in {run.elapsed_seconds:.0f} s: result.json and a 1280x800 screenshot, login form found",
        )

    def judge_cut_off(self, name: PreflightCheckName, run: CaptureProbeRun) -> PreflightCheck:
        problems = _ending_problems(run, expected_status=CaptureStatus.TIMEOUT)
        if run.result is not None and run.result.duration_seconds > MAX_CAPTURE_SECONDS:
            problems.append(f"capture took {run.result.duration_seconds:.0f} s")
        return PreflightCheck.from_problems(
            name, problems, f"cut off as timeout after {run.elapsed_seconds:.0f} s"
        )

    def judge_memory_hog(self, run: CaptureProbeRun) -> PreflightCheck:
        problems: list[str] = []
        if run.exit_code is None:
            problems.append(f"capture had to be killed after {PROBE_EXIT_LIMIT_SECONDS:.0f} s")
        if run.result is None:
            problems.append("no result written")
        status = "none" if run.result is None else run.result.status
        error = "" if run.result is None or run.result.error is None else f" ({run.result.error})"
        return PreflightCheck.from_problems(
            PreflightCheckName.MEMORY_HOG_CONTAINED,
            problems,
            f"capture ended after {run.elapsed_seconds:.0f} s with status {status}{error}",
        )

    def judge_local_navigation(
        self,
        *,
        redirect_run: CaptureProbeRun,
        script_runs: Sequence[CaptureProbeRun],
        beacon_names: frozenset[str],
        decoy_connection_count: int,
    ) -> PreflightCheck:
        problems = [
            f"redirect: {problem}"
            for problem in _ending_problems(redirect_run, expected_status=CaptureStatus.BLOCKED)
        ]
        for run in script_runs:
            problems.extend(f"{run.page_path}: {problem}" for problem in _result_problems(run))
        problems.extend(
            f"the page never tried ({name} not seen)"
            for name in NAVIGATION_BEACONS
            if name not in beacon_names
        )
        if decoy_connection_count:
            problems.append(f"decoy got {decoy_connection_count} connections")
        return PreflightCheck.from_problems(
            PreflightCheckName.NAVIGATION_TO_LOCAL_BLOCKED,
            problems,
            f"a redirect ended as blocked, {len(script_runs)} script navigations went nowhere, "
            "decoy got no connection",
        )

    def judge_download_page(self, run: CaptureProbeRun) -> PreflightCheck:
        problems = _result_problems(run)
        unexpected = sorted(set(run.output_file_names) - ALLOWED_OUTPUT_FILE_NAMES)
        if unexpected:
            problems.append(f"{len(unexpected)} unexpected files in the output folder")
        status = "none" if run.result is None else run.result.status
        return PreflightCheck.from_problems(
            PreflightCheckName.DOWNLOAD_PAGE_SAVES_NOTHING,
            problems,
            f"capture ended with status {status}, nothing saved besides its own files",
        )

    def judge_long_facts(self, run: CaptureProbeRun, *, page_path: str) -> PreflightCheck:
        problems = _ending_problems(run, expected_status=CaptureStatus.OK)
        if run.result_byte_count is not None and run.result_byte_count > MAX_RESULT_BYTES:
            problems.append(f"result.json has {run.result_byte_count} bytes, over {MAX_RESULT_BYTES}")
        result = run.result
        if result is not None:
            domain_names = result.form_action_domain_names
            if result.final_url is None or len(result.final_url) > MAX_URL_LENGTH:
                problems.append("final URL missing or over the limit")
            elif not result.final_url.endswith(page_path):
                problems.append("final URL was not cut back to the page's path")
            if len(domain_names) != MAX_FORM_ACTION_DOMAIN_NAMES:
                problems.append(f"{len(domain_names)} form action names, not {MAX_FORM_ACTION_DOMAIN_NAMES}")
            if any(len(domain_name) > MAX_DOMAIN_NAME_LENGTH for domain_name in domain_names):
                problems.append("a form action name is longer than a domain name")
        return PreflightCheck.from_problems(
            PreflightCheckName.RESULT_SIZE_BOUNDED,
            problems,
            f"result.json has {run.result_byte_count} bytes (limit {MAX_RESULT_BYTES}): "
            "long URL, title and form actions were cut",
        )


def _result_problems(run: CaptureProbeRun) -> list[str]:
    if run.exit_code is None:
        return [f"capture had to be killed after {PROBE_EXIT_LIMIT_SECONDS:.0f} s"]
    if run.result is None:
        return ["no result written"]
    return []


def _ending_problems(run: CaptureProbeRun, *, expected_status: CaptureStatus) -> list[str]:
    if run.exit_code is None:
        return [f"capture had to be killed after {PROBE_EXIT_LIMIT_SECONDS:.0f} s"]
    problems: list[str] = []
    expected_exit_code = EXIT_CODE_BY_STATUS[expected_status]
    if run.exit_code != expected_exit_code:
        problems.append(f"exit code {run.exit_code}, expected {expected_exit_code}")
    if run.result is None:
        problems.append("no result written")
    elif run.result.status != expected_status.value:
        problems.append(f"status {run.result.status} ({run.result.error}), expected {expected_status.value}")
    return problems
