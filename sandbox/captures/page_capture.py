import hashlib
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Literal
from urllib.parse import urlsplit

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Response
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError

from captures.browser_session import BrowserSession
from captures.capture_errors import DeadlineReachedError, ResultNotWrittenError
from captures.capture_progress import CaptureProgress
from captures.capture_result import CaptureStatus, clean_title
from captures.deadline import Deadline
from captures.defanged_text import defang_text, defang_url
from captures.event_log import CaptureEvent, EventLog
from captures.page_code import PageCode
from captures.page_forms import PageForms
from captures.redirect_steps import NavigationRecorder
from captures.request_policy import ALLOWED_SCHEMES, BlockReason
from captures.result_writer import ResultWriter
from captures.url import Url, shorten_final_url

NAVIGATION_RESERVE_SECONDS: Final = 8.0
SETTLE_RESERVE_SECONDS: Final = 5.0
SCREENSHOT_RESERVE_SECONDS: Final = 2.0
MIN_FACT_SECONDS: Final = 0.5
SETTLE_SECONDS: Final = 2.0
MAX_FRAMES_SCANNED: Final = 10
SOCKS_REFUSAL_CODE: Final = "net::ERR_SOCKS_CONNECTION_FAILED"
POLICY_REFUSAL_CODES: Final = frozenset(
    {
        "net::ERR_BLOCKED_BY_CLIENT",
        SOCKS_REFUSAL_CODE,
        "net::ERR_PROXY_CONNECTION_FAILED",
        "net::ERR_TUNNEL_CONNECTION_FAILED",
    }
)
_NETWORK_ERROR_PATTERN: Final = re.compile(r"net::ERR_[A-Z0-9_]+")


class CaptureStep(StrEnum):
    """The steps after navigation, named in the log when one is skipped."""

    SETTLE = "settle"
    SCREENSHOT = "screenshot"
    TITLE = "title"
    HTML = "html"
    FRAMES = "frames"


class SkipCause(StrEnum):
    """Why a step was skipped."""

    DEADLINE = "deadline"
    BROWSER_ERROR = "browser_error"
    WRITE_FAILED = "write_failed"


@dataclass(frozen=True, slots=True, kw_only=True)
class CaptureOutcome:
    """How a page capture ended, before the result is written."""

    status: CaptureStatus
    error: str | None


@dataclass(frozen=True, slots=True, kw_only=True)
class NavigationFailure:
    """What is known when the main document failed to load, and the outcome that follows from it."""

    code: str | None
    has_crashed: bool
    navigation_block: BlockReason | None
    connection_block: BlockReason | None
    has_unresolved_name: bool

    def to_outcome(self) -> CaptureOutcome:
        if self.has_crashed:
            return CaptureOutcome(status=CaptureStatus.ERROR, error="page crashed")
        if self.navigation_block is not None:
            return _blocked_outcome(self.navigation_block)
        if self.code in POLICY_REFUSAL_CODES and self.connection_block is not None:
            return _blocked_outcome(self.connection_block)
        if self.code == SOCKS_REFUSAL_CODE and self.has_unresolved_name:
            return CaptureOutcome(status=CaptureStatus.ERROR, error="navigation failed: name not resolved")
        return CaptureOutcome(
            status=CaptureStatus.ERROR, error=f"navigation failed: {self.code or 'unknown error'}"
        )


def _blocked_outcome(reason: BlockReason) -> CaptureOutcome:
    return CaptureOutcome(status=CaptureStatus.BLOCKED, error=f"blocked by the request policy: {reason}")


class PageCapture:
    """Loads one URL, then records its screenshot, final URL, redirects, title, HTML hash, forms and code."""

    def __init__(
        self,
        *,
        session: BrowserSession,
        deadline: Deadline,
        progress: CaptureProgress,
        writer: ResultWriter,
        event_log: EventLog,
    ) -> None:
        self._session = session
        self._deadline = deadline
        self._progress = progress
        self._writer = writer
        self._event_log = event_log
        self._has_run_out_of_time = False
        self._navigation_recorder = NavigationRecorder()
        self._response: Response | None = None

    def capture(self, url: Url) -> CaptureOutcome:
        self._session.page.on("framenavigated", self._navigation_recorder.note_navigation)
        outcome = self._navigate(url)
        if outcome.status not in {CaptureStatus.OK, CaptureStatus.TIMEOUT}:
            return outcome
        self._settle()
        self._record_redirect_steps()
        self._take_screenshot()
        self._gather_page_facts(url)
        if self._session.events.crash_count > 0:
            return CaptureOutcome(status=CaptureStatus.ERROR, error="page crashed")
        if outcome.status is CaptureStatus.OK and self._has_run_out_of_time:
            return CaptureOutcome(
                status=CaptureStatus.TIMEOUT, error="capture deadline reached before every fact"
            )
        return outcome

    def _navigate(self, url: Url) -> CaptureOutcome:
        page = self._session.page
        try:
            timeout = self._deadline.step_timeout_milliseconds(reserve_seconds=NAVIGATION_RESERVE_SECONDS)
            response = page.goto(url.text, wait_until="load", timeout=timeout)
        except DeadlineReachedError:
            self._has_run_out_of_time = True
            return CaptureOutcome(
                status=CaptureStatus.TIMEOUT, error="capture deadline reached before loading"
            )
        except PlaywrightTimeoutError:
            self._event_log.record(CaptureEvent.NAVIGATION_TIMED_OUT)
            return CaptureOutcome(status=CaptureStatus.TIMEOUT, error="page did not finish loading in time")
        except PlaywrightError as error:
            return self._describe_navigation_failure(str(error))
        self._response = response
        self._event_log.record(
            CaptureEvent.NAVIGATION_FINISHED,
            final_url=defang_url(page.url),
            http_status=None if response is None else response.status,
        )
        return CaptureOutcome(status=CaptureStatus.OK, error=None)

    def _record_redirect_steps(self) -> None:
        try:
            steps = self._navigation_recorder.find_steps(self._response)
        except PlaywrightError:
            return
        self._progress.redirect_steps = steps
        if steps is not None:
            self._event_log.record(CaptureEvent.REDIRECTS_RECORDED, redirect_step_count=len(steps))

    def _describe_navigation_failure(self, message: str) -> CaptureOutcome:
        match = _NETWORK_ERROR_PATTERN.search(message)
        code = None if match is None else match[0]
        self._event_log.record(CaptureEvent.NAVIGATION_FAILED, error_code=defang_text(code or "unknown"))
        navigation_blocks = [
            blocked.reason for blocked in self._session.route_guard.blocked_requests if blocked.is_navigation
        ]
        connection_blocks = [blocked.reason for blocked in self._session.proxy.blocked_destinations]
        failure = NavigationFailure(
            code=code,
            has_crashed=self._session.events.crash_count > 0 or "crash" in message.lower(),
            navigation_block=next(iter(navigation_blocks), None),
            connection_block=next(iter(connection_blocks), None),
            has_unresolved_name=bool(self._session.proxy.unresolved_host_names),
        )
        return failure.to_outcome()

    def _settle(self) -> None:
        if self._wait_for_load_state("networkidle"):
            self._wait_for_load_state("load")

    def _wait_for_load_state(self, state: Literal["load", "networkidle"]) -> bool:
        try:
            timeout = self._deadline.step_timeout_milliseconds(
                reserve_seconds=SETTLE_RESERVE_SECONDS, cap_seconds=SETTLE_SECONDS
            )
            self._session.page.wait_for_load_state(state, timeout=timeout)
        except DeadlineReachedError:
            self._skip(CaptureStep.SETTLE, SkipCause.DEADLINE)
            return False
        except PlaywrightTimeoutError:
            return True
        except PlaywrightError:
            self._skip(CaptureStep.SETTLE, SkipCause.BROWSER_ERROR)
            return False
        return True

    def _take_screenshot(self) -> None:
        try:
            timeout = self._deadline.step_timeout_milliseconds(reserve_seconds=SCREENSHOT_RESERVE_SECONDS)
            png_bytes = self._session.page.screenshot(type="png", full_page=False, timeout=timeout)
        except (DeadlineReachedError, PlaywrightTimeoutError):
            self._skip(CaptureStep.SCREENSHOT, SkipCause.DEADLINE)
            return
        except PlaywrightError:
            self._skip(CaptureStep.SCREENSHOT, SkipCause.BROWSER_ERROR)
            return
        try:
            file_name = self._writer.write_screenshot(png_bytes)
        except ResultNotWrittenError:
            self._skip(CaptureStep.SCREENSHOT, SkipCause.WRITE_FAILED)
            return
        self._progress.screenshot_file = file_name
        self._event_log.record(CaptureEvent.SCREENSHOT_SAVED, byte_count=len(png_bytes))

    def _gather_page_facts(self, url: Url) -> None:
        self._record_loaded_from_domain_names()
        frame_count = self._read_page_facts(url)
        self._record_loaded_from_domain_names()
        if frame_count is not None:
            self._log_page_facts(frame_count)

    def _read_page_facts(self, url: Url) -> int | None:
        page = self._session.page
        document_url = url.text
        if _is_web_url(page.url):
            document_url = page.url
            self._progress.final_url = shorten_final_url(page.url)
        if not self._has_time_for(CaptureStep.TITLE):
            return None
        try:
            self._progress.title = clean_title(page.title())
        except PlaywrightError:
            self._skip(CaptureStep.TITLE, SkipCause.BROWSER_ERROR)
        if not self._has_time_for(CaptureStep.HTML):
            return None
        try:
            html = page.content()
        except PlaywrightError:
            self._skip(CaptureStep.HTML, SkipCause.BROWSER_ERROR)
            return None
        self._progress.html_sha256 = hashlib.sha256(html.encode("utf-8", "surrogatepass")).hexdigest()
        forms = self._record_forms(PageForms.scan(html, document_url=document_url))
        page_code = self._record_page_code(PageCode.scan(html))
        return self._scan_frames(forms, page_code, document_url=document_url)

    def _scan_frames(self, forms: PageForms, page_code: PageCode, *, document_url: str) -> int:
        frames = self._session.page.frames[1 : MAX_FRAMES_SCANNED + 1]
        for frame in frames:
            if not self._has_time_for(CaptureStep.FRAMES):
                break
            try:
                frame_html = frame.content()
            except PlaywrightError:
                continue
            frame_url = frame.url if _is_web_url(frame.url) else document_url
            forms = self._record_forms(
                forms.combined_with(PageForms.scan(frame_html, document_url=frame_url))
            )
            page_code = self._record_page_code(page_code.combined_with(PageCode.scan(frame_html)))
        return len(frames)

    def _record_forms(self, forms: PageForms) -> PageForms:
        self._progress.has_login_form = forms.has_login_form
        self._progress.form_action_domain_names = forms.action_domain_names
        return forms

    def _record_page_code(self, page_code: PageCode) -> PageCode:
        self._progress.page_code_signs = tuple(sign.value for sign in page_code.signs)
        self._progress.site_builders = tuple(builder.value for builder in page_code.site_builders)
        return page_code

    def _record_loaded_from_domain_names(self) -> None:
        self._progress.loaded_from_domain_names = self._session.route_guard.loaded_from_domain_names

    def _log_page_facts(self, frame_count: int) -> None:
        progress = self._progress
        self._event_log.record(
            CaptureEvent.PAGE_FACTS_GATHERED,
            has_title=progress.title is not None,
            has_login_form=progress.has_login_form,
            form_action_domain_count=len(progress.form_action_domain_names),
            page_code_sign_count=len(progress.page_code_signs or ()),
            loaded_from_domain_count=len(progress.loaded_from_domain_names),
            frame_count=frame_count,
        )

    def _has_time_for(self, step: CaptureStep) -> bool:
        if self._deadline.remaining_seconds() >= MIN_FACT_SECONDS:
            return True
        self._skip(step, SkipCause.DEADLINE)
        return False

    def _skip(self, step: CaptureStep, cause: SkipCause) -> None:
        if cause is SkipCause.DEADLINE:
            self._has_run_out_of_time = True
        self._event_log.record(CaptureEvent.STEP_SKIPPED, step=step, cause=cause)


def _is_web_url(text: str) -> bool:
    try:
        return urlsplit(text).scheme in ALLOWED_SCHEMES
    except ValueError:
        return False
