import json
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Final, cast

import pytest

from captures.browser_session import BrowserSession
from captures.capture_id import CandidateId, CaptureId
from captures.capture_progress import CaptureProgress
from captures.capture_result import CaptureStatus
from captures.deadline import Deadline
from captures.event_log import EventLog
from captures.page_capture import SOCKS_REFUSAL_CODE, CaptureOutcome, NavigationFailure, PageCapture
from captures.request_policy import BlockReason, RequestPolicy
from captures.result_writer import PNG_SIGNATURE, ResultWriter
from captures.route_guard import RouteGuard
from captures.socks_policy_proxy import SocksPolicyProxy
from captures.url import Url
from tests.fakes import (
    START,
    FakeAddressResolver,
    FakeClock,
    FakeNavigationResponse,
    make_navigation_response,
    make_route,
    open_log_file,
)

JOB_URL: Final = Url.parse("https://login.example.test/")

NOTHING_KNOWN: Final = NavigationFailure(
    code=None,
    has_crashed=False,
    navigation_block=None,
    connection_block=None,
    has_unresolved_name=False,
)


def _failure(
    *,
    code: str | None = SOCKS_REFUSAL_CODE,
    has_crashed: bool = False,
    navigation_block: BlockReason | None = None,
    connection_block: BlockReason | None = None,
    has_unresolved_name: bool = False,
) -> NavigationFailure:
    return NavigationFailure(
        code=code,
        has_crashed=has_crashed,
        navigation_block=navigation_block,
        connection_block=connection_block,
        has_unresolved_name=has_unresolved_name,
    )


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        (
            _failure(has_crashed=True, navigation_block=BlockReason.PRIVATE_ADDRESS),
            CaptureOutcome(status=CaptureStatus.ERROR, error="page crashed"),
        ),
        (
            _failure(code="net::ERR_BLOCKED_BY_CLIENT", navigation_block=BlockReason.LOCAL_NAME),
            CaptureOutcome(status=CaptureStatus.BLOCKED, error="blocked by the request policy: local_name"),
        ),
        (
            _failure(connection_block=BlockReason.PRIVATE_ADDRESS),
            CaptureOutcome(
                status=CaptureStatus.BLOCKED, error="blocked by the request policy: private_address"
            ),
        ),
        (
            _failure(connection_block=BlockReason.PRIVATE_ADDRESS, has_unresolved_name=True),
            CaptureOutcome(
                status=CaptureStatus.BLOCKED, error="blocked by the request policy: private_address"
            ),
        ),
        (
            _failure(has_unresolved_name=True),
            CaptureOutcome(status=CaptureStatus.ERROR, error="navigation failed: name not resolved"),
        ),
        (
            _failure(code="net::ERR_CONNECTION_RESET", connection_block=BlockReason.PRIVATE_ADDRESS),
            CaptureOutcome(status=CaptureStatus.ERROR, error="navigation failed: net::ERR_CONNECTION_RESET"),
        ),
        (
            _failure(),
            CaptureOutcome(status=CaptureStatus.ERROR, error=f"navigation failed: {SOCKS_REFUSAL_CODE}"),
        ),
        (NOTHING_KNOWN, CaptureOutcome(status=CaptureStatus.ERROR, error="navigation failed: unknown error")),
    ],
)
def test_navigation_failure_names_the_cause_the_records_support(
    failure: NavigationFailure, expected: CaptureOutcome
) -> None:
    assert failure.to_outcome() == expected


def test_name_that_did_not_resolve_is_not_reported_for_other_codes() -> None:
    failure = _failure(code="net::ERR_CONNECTION_REFUSED", has_unresolved_name=True)

    assert failure.to_outcome().error == "navigation failed: net::ERR_CONNECTION_REFUSED"


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeFrame:
    """A frame showing fixed HTML; ``parent_frame`` is ``None`` for the page's main frame."""

    url: str
    html: str
    parent_frame: "FakeFrame | None" = None

    def content(self) -> str:
        return self.html


@dataclass(frozen=True, slots=True, kw_only=True)
class FakePage:
    """A page that loads at once and shows fixed HTML and frames."""

    url: str
    html: str
    child_frames: Sequence[FakeFrame] = ()
    on_read: Callable[[], None] = lambda: None
    shown_urls: Sequence[str] = ()
    response: FakeNavigationResponse | None = None
    navigation_handlers: list[Callable[[FakeFrame], None]] = field(default_factory=list)

    @property
    def frames(self) -> list[FakeFrame]:
        return [self._main_frame(self.url), *self.child_frames]

    def on(self, event: str, handler: Callable[[FakeFrame], None]) -> None:
        if event == "framenavigated":
            self.navigation_handlers.append(handler)

    def goto(self, url: str, **options: object) -> FakeNavigationResponse | None:
        main_frame = self._main_frame(self.url)
        shown_frames = [self._main_frame(shown_url) for shown_url in self.shown_urls] or [main_frame]
        child_frames = [replace(child, parent_frame=main_frame) for child in self.child_frames]
        for frame in [*shown_frames, *child_frames]:
            for handler in self.navigation_handlers:
                handler(frame)
        return self.response

    def _main_frame(self, url: str) -> FakeFrame:
        return FakeFrame(url=url, html=self.html)

    def wait_for_load_state(self, state: str, **options: object) -> None: ...

    def screenshot(self, **options: object) -> bytes:
        return PNG_SIGNATURE + b"fake image"

    def title(self) -> str:
        return "Maple Leaf Savings - Verify"

    def content(self) -> str:
        self.on_read()
        return self.html


@dataclass(frozen=True, slots=True)
class FakeSessionEvents:
    """No pop-ups, dialogs or crashes."""

    crash_count: int = 0


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeBrowserSession:
    """The parts of a browser session that PageCapture uses, around a fake page."""

    page: FakePage
    route_guard: RouteGuard
    proxy: SocksPolicyProxy
    events: FakeSessionEvents = field(default_factory=FakeSessionEvents)


@dataclass(frozen=True, slots=True, kw_only=True)
class CaptureBench:
    """A route guard, progress and event log for one capture of a fake page."""

    route_guard: RouteGuard
    progress: CaptureProgress
    event_log: EventLog
    clock: FakeClock
    output_folder: Path

    def capture(self, page: FakePage, *, deadline_seconds: float = 30.0) -> CaptureOutcome:
        fake_session = FakeBrowserSession(
            page=page,
            route_guard=self.route_guard,
            proxy=SocksPolicyProxy(
                policy=RequestPolicy(), resolver=FakeAddressResolver({}), event_log=self.event_log
            ),
        )
        session = cast(BrowserSession, fake_session)
        page_capture = PageCapture(
            session=session,
            deadline=Deadline(clock=self.clock, seconds=deadline_seconds),
            progress=self.progress,
            writer=ResultWriter(self.output_folder),
            event_log=self.event_log,
        )
        return page_capture.capture(JOB_URL)


@pytest.fixture
def bench(tmp_path: Path) -> Iterator[CaptureBench]:
    output_folder = tmp_path / "out"
    output_folder.mkdir()
    clock = FakeClock()
    with open_log_file(tmp_path / "log.jsonl", clock) as event_log:
        yield CaptureBench(
            route_guard=RouteGuard(policy=RequestPolicy(), event_log=event_log),
            progress=CaptureProgress(
                capture_id=CaptureId("0123456789abcdef"),
                candidate_id=CandidateId("a1b2c3d4e5f6"),
                requested_url=JOB_URL.text,
                started_at=START,
            ),
            event_log=event_log,
            clock=clock,
            output_folder=output_folder,
        )


def _logged_events(log_file: Path, event: str) -> list[dict[str, object]]:
    lines = [json.loads(line) for line in log_file.read_text(encoding="ascii").splitlines()]
    return [line for line in lines if line["event"] == event]


def test_capture_reports_the_page_code_of_the_page_and_its_frames(
    bench: CaptureBench, tmp_path: Path
) -> None:
    page = FakePage(
        url="https://login.example.test/verify",
        html='<meta name="robots" content="noindex"><input name="cardNumber">',
        child_frames=(
            FakeFrame(url="https://frame.example.test/", html='<input autocomplete="one-time-code">'),
        ),
    )

    outcome = bench.capture(page)

    assert outcome == CaptureOutcome(status=CaptureStatus.OK, error=None)
    assert bench.progress.page_code_signs == (
        "asks_for_card_number",
        "asks_for_one_time_code",
        "hides_from_search_engines",
    )
    [facts] = _logged_events(tmp_path / "log.jsonl", "page_facts_gathered")
    assert facts["page_code_sign_count"] == 3
    assert facts["frame_count"] == 1


def test_capture_reports_where_the_page_loaded_files_from_counting_them_in_the_log(
    bench: CaptureBench, tmp_path: Path
) -> None:
    for route in (
        make_route("https://cdn.example.com/app.js"),
        make_route("https://fonts.example.test/font.woff2"),
        make_route("https://login.example.test/verify", is_navigation=True),
        make_route("http://192.0.2.1/admin.png"),
    ):
        bench.route_guard.handle(route)
    late_file = make_route("https://late.example.com/pixel.gif")
    page = FakePage(
        url="https://login.example.test/verify",
        html="<p>Verify</p>",
        on_read=lambda: bench.route_guard.handle(late_file),
    )

    bench.capture(page)

    assert bench.progress.loaded_from_domain_names == (
        "cdn.example.com",
        "fonts.example.test",
        "late.example.com",
    )
    [facts] = _logged_events(tmp_path / "log.jsonl", "page_facts_gathered")
    assert facts["loaded_from_domain_count"] == 3
    assert "example" not in json.dumps(facts)


def test_capture_with_no_time_to_read_the_html_has_no_page_code_but_keeps_the_files_loaded(
    bench: CaptureBench, tmp_path: Path
) -> None:
    bench.route_guard.handle(make_route("https://cdn.example.com/app.js"))
    page = FakePage(url="https://login.example.test/verify", html="<script>navigator.webdriver</script>")

    outcome = bench.capture(page, deadline_seconds=0.4)

    assert outcome.status is CaptureStatus.TIMEOUT
    assert bench.progress.page_code_signs is None
    assert bench.progress.loaded_from_domain_names == ("cdn.example.com",)
    assert _logged_events(tmp_path / "log.jsonl", "page_facts_gathered") == []
    result = bench.progress.to_result(status=outcome.status, error=outcome.error, finished_at=START)
    assert result.to_json_object()["page_code_signs"] is None


def test_capture_records_the_servers_redirects_and_the_pages_own_moves_logging_only_their_count(
    bench: CaptureBench, tmp_path: Path
) -> None:
    page = FakePage(
        url="https://www.bank.example.com/en/",
        html="<p>Welcome</p>",
        child_frames=(FakeFrame(url="https://ads.example.com/", html=""),),
        shown_urls=("https://www.login.example.test/", "https://www.bank.example.com/en/"),
        response=make_navigation_response(
            "https://www.login.example.test/", redirects=[("https://login.example.test/", 301)]
        ),
    )

    bench.capture(page)

    result = bench.progress.to_result(status=CaptureStatus.OK, error=None, finished_at=START)
    assert result.to_json_object()["redirect_steps"] == [
        {"host": "www.login.example.test", "method": "http", "status": 301},
        {"host": "www.bank.example.com", "method": "page", "status": None},
    ]
    [recorded] = _logged_events(tmp_path / "log.jsonl", "redirects_recorded")
    assert recorded["redirect_step_count"] == 2
    assert "example" not in json.dumps(recorded)


def test_capture_without_a_response_leaves_the_redirects_unknown(bench: CaptureBench, tmp_path: Path) -> None:
    bench.capture(FakePage(url="https://login.example.test/", html="<p>Verify</p>"))

    assert bench.progress.redirect_steps is None
    assert _logged_events(tmp_path / "log.jsonl", "redirects_recorded") == []


def test_capture_reports_the_site_builders_whose_marks_the_page_or_its_frames_carry(
    bench: CaptureBench,
) -> None:
    page = FakePage(
        url="https://login.example.test/",
        html='<meta name="generator" content="Wix.com Website Builder">',
        child_frames=(
            FakeFrame(url="https://frame.example.test/", html='<meta name="author" content="Lovable">'),
        ),
    )

    bench.capture(page)

    assert bench.progress.site_builders == ("lovable", "wix")
