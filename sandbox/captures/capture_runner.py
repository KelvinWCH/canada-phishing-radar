import contextlib
import os
import resource
import signal
from pathlib import Path
from types import FrameType
from typing import Final

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright

from captures.browser_session import open_browser_session
from captures.capture_errors import InvalidJobError, ResultNotWrittenError
from captures.capture_job import CaptureJob
from captures.capture_progress import CaptureProgress
from captures.capture_result import CaptureStatus
from captures.clock import Clock
from captures.deadline import Deadline
from captures.defanged_text import defang_text
from captures.event_log import CaptureEvent, EventLog
from captures.page_capture import CaptureOutcome, PageCapture
from captures.request_policy import RequestPolicy
from captures.result_writer import ResultWriter

CAPTURE_DEADLINE_SECONDS: Final = 30.0
WRITE_GRACE_SECONDS: Final = 0.5
EXIT_CODE_BY_STATUS: Final = {
    CaptureStatus.OK: 0,
    CaptureStatus.ERROR: 1,
    CaptureStatus.TIMEOUT: 3,
    CaptureStatus.BLOCKED: 4,
}
EXIT_CODE_RESULT_NOT_WRITTEN: Final = 2


class CaptureRunner:
    """Runs one capture and makes sure it ends with a result, whatever happens."""

    def __init__(
        self,
        *,
        job_file: Path,
        writer: ResultWriter,
        policy: RequestPolicy,
        clock: Clock,
        event_log: EventLog,
    ) -> None:
        self._job_file = job_file
        self._writer = writer
        self._policy = policy
        self._clock = clock
        self._event_log = event_log
        self._progress = CaptureProgress(
            capture_id=None, candidate_id=None, requested_url=None, started_at=clock.now()
        )
        self._exit_code: int | None = None
        self._is_writing = False

    def run(self) -> int:
        _disable_core_dumps()
        self._progress.started_at = self._clock.now()
        deadline = Deadline(clock=self._clock, seconds=CAPTURE_DEADLINE_SECONDS)
        previous_handler = signal.signal(signal.SIGALRM, self._on_deadline)
        signal.setitimer(signal.ITIMER_REAL, CAPTURE_DEADLINE_SECONDS)
        try:
            return self._run_job(deadline)
        except Exception as error:
            self._event_log.record(CaptureEvent.BROWSER_FAILED, error_type=defang_text(type(error).__name__))
            return self._write_result(
                CaptureOutcome(status=CaptureStatus.ERROR, error="unexpected capture failure")
            )
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, signal.SIG_DFL if previous_handler is None else previous_handler)

    def _run_job(self, deadline: Deadline) -> int:
        try:
            job = CaptureJob.read(self._job_file)
        except InvalidJobError as error:
            self._progress.capture_id = error.capture_id
            self._progress.candidate_id = error.candidate_id
            self._event_log.record(CaptureEvent.JOB_REJECTED, problem=error.problem)
            return self._write_result(
                CaptureOutcome(status=CaptureStatus.ERROR, error=f"invalid job: {error.problem.value}")
            )
        self._progress.capture_id = job.capture_id
        self._progress.candidate_id = job.candidate_id
        self._progress.requested_url = job.url.text
        self._event_log.record(
            CaptureEvent.CAPTURE_STARTED,
            capture_id=job.capture_id,
            candidate_id=job.candidate_id,
            url=job.url.defanged(),
        )
        reason = self._policy.find_block_reason_for_url(job.url.text)
        if reason is not None:
            self._event_log.record(CaptureEvent.URL_BLOCKED, url=job.url.defanged(), reason=reason)
            return self._write_result(
                CaptureOutcome(
                    status=CaptureStatus.BLOCKED, error=f"requested URL is not allowed: {reason.value}"
                )
            )
        return self._capture(job, deadline)

    def _capture(self, job: CaptureJob, deadline: Deadline) -> int:
        try:
            with (
                sync_playwright() as playwright,
                open_browser_session(playwright, policy=self._policy, event_log=self._event_log) as session,
            ):
                self._event_log.record(CaptureEvent.BROWSER_STARTED)
                page_capture = PageCapture(
                    session=session,
                    deadline=deadline,
                    progress=self._progress,
                    writer=self._writer,
                    event_log=self._event_log,
                )
                return self._write_result(page_capture.capture(job.url))
        except PlaywrightError as error:
            if self._exit_code is not None:
                return self._exit_code
            first_line = str(error).strip().splitlines()[0] if str(error).strip() else "unknown"
            self._event_log.record(CaptureEvent.BROWSER_FAILED, error=defang_text(first_line))
            return self._write_result(
                CaptureOutcome(status=CaptureStatus.ERROR, error="browser failed or crashed")
            )

    def _write_result(self, outcome: CaptureOutcome) -> int:
        if self._exit_code is not None:
            return self._exit_code
        result = self._progress.to_result(
            status=outcome.status, error=outcome.error, finished_at=self._clock.now()
        )
        self._is_writing = True
        try:
            self._writer.write_result(result)
            self._exit_code = EXIT_CODE_BY_STATUS[outcome.status]
        except ResultNotWrittenError:
            self._exit_code = EXIT_CODE_RESULT_NOT_WRITTEN
            self._event_log.record(CaptureEvent.RESULT_NOT_WRITTEN)
            return self._exit_code
        finally:
            self._is_writing = False
        self._event_log.record(
            CaptureEvent.RESULT_WRITTEN,
            status=outcome.status,
            has_screenshot=result.screenshot_file is not None,
        )
        return self._exit_code

    def _on_deadline(self, signal_number: int, frame: FrameType | None) -> None:
        if self._is_writing:
            signal.setitimer(signal.ITIMER_REAL, WRITE_GRACE_SECONDS)
            return
        if self._exit_code is None:
            self._event_log.record(CaptureEvent.DEADLINE_REACHED)
            self._writer.remove_temporary_files()
            self._write_result(CaptureOutcome(status=CaptureStatus.TIMEOUT, error="capture deadline reached"))
        os._exit(EXIT_CODE_RESULT_NOT_WRITTEN if self._exit_code is None else self._exit_code)


def _disable_core_dumps() -> None:
    with contextlib.suppress(ValueError, OSError):
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
