import contextlib
import shutil
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from playwright.sync_api import Browser, BrowserContext, Dialog, Download, Page, Playwright, ViewportSize
from playwright.sync_api import Error as PlaywrightError

from captures.event_log import CaptureEvent, EventLog
from captures.request_policy import RequestPolicy
from captures.route_guard import RouteGuard
from captures.socks_policy_proxy import AddressResolver, SocksPolicyProxy, SystemAddressResolver

CHROMIUM_SANDBOX: Final = False
VIEWPORT: Final = ViewportSize(width=1280, height=800)
LOCALE: Final = "en-CA"
LAUNCH_TIMEOUT_MILLISECONDS: Final = 20_000.0
BROWSER_ARGUMENTS: Final = (
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-quic",
    "--js-flags=--max-old-space-size=512",
    "--deny-permission-prompts",
    "--block-new-web-contents",
)


class SessionEvents:
    """Handles what a capture never lets through (pop-ups, dialogs, downloads) and notes crashes."""

    def __init__(self, *, event_log: EventLog, main_page: Page) -> None:
        self._event_log = event_log
        self._main_page = main_page
        self.popup_count = 0
        self.dialog_count = 0
        self.download_count = 0
        self.crash_count = 0

    def close_new_page(self, page: Page) -> None:
        if page is self._main_page:
            return
        self.popup_count += 1
        with contextlib.suppress(PlaywrightError):
            page.close()
        self._event_log.record(CaptureEvent.POPUP_CLOSED)

    def dismiss_dialog(self, dialog: Dialog) -> None:
        self.dialog_count += 1
        with contextlib.suppress(PlaywrightError):
            dialog.dismiss()
        self._event_log.record(CaptureEvent.DIALOG_DISMISSED)

    def refuse_download(self, download: Download) -> None:
        self.download_count += 1
        with contextlib.suppress(PlaywrightError):
            download.cancel()
        self._event_log.record(CaptureEvent.DOWNLOAD_REFUSED)

    def note_crash(self, page: Page) -> None:
        self.crash_count += 1
        self._event_log.record(CaptureEvent.PAGE_CRASHED)


@dataclass(frozen=True, slots=True, kw_only=True)
class BrowserSession:
    """A locked-down browser with one page, ready to load a URL."""

    page: Page
    context: BrowserContext
    proxy: SocksPolicyProxy
    route_guard: RouteGuard
    events: SessionEvents
    downloads_folder: Path


@contextmanager
def open_browser_session(
    playwright: Playwright,
    *,
    policy: RequestPolicy,
    event_log: EventLog,
    resolver: AddressResolver | None = None,
) -> Iterator[BrowserSession]:
    """Start Chromium behind the policy proxy, with a fresh, locked-down context and one page."""
    proxy = SocksPolicyProxy(policy=policy, resolver=resolver or SystemAddressResolver(), event_log=event_log)
    proxy_port = proxy.start()
    downloads_folder = Path(tempfile.mkdtemp(prefix="capture-downloads-"))
    try:
        browser = playwright.chromium.launch(
            headless=True,
            chromium_sandbox=CHROMIUM_SANDBOX,
            args=list(BROWSER_ARGUMENTS),
            proxy={"server": f"socks5://127.0.0.1:{proxy_port}"},
            downloads_path=downloads_folder,
            timeout=LAUNCH_TIMEOUT_MILLISECONDS,
        )
        try:
            yield _open_session(
                browser, policy=policy, event_log=event_log, proxy=proxy, folder=downloads_folder
            )
        finally:
            _close_quietly(browser)
    finally:
        proxy.stop()
        shutil.rmtree(downloads_folder, ignore_errors=True)


def _open_session(
    browser: Browser, *, policy: RequestPolicy, event_log: EventLog, proxy: SocksPolicyProxy, folder: Path
) -> BrowserSession:
    context = browser.new_context(
        viewport=VIEWPORT,
        screen=VIEWPORT,
        device_scale_factor=1,
        locale=LOCALE,
        accept_downloads=False,
        service_workers="block",
        permissions=[],
        java_script_enabled=True,
        ignore_https_errors=False,
        bypass_csp=False,
    )
    route_guard = RouteGuard(policy=policy, event_log=event_log)
    route_guard.install(context)
    page = context.new_page()
    events = SessionEvents(event_log=event_log, main_page=page)
    context.on("page", events.close_new_page)
    context.on("dialog", events.dismiss_dialog)
    page.on("download", events.refuse_download)
    page.on("crash", events.note_crash)
    return BrowserSession(
        page=page,
        context=context,
        proxy=proxy,
        route_guard=route_guard,
        events=events,
        downloads_folder=folder,
    )


def _close_quietly(browser: Browser) -> None:
    with contextlib.suppress(PlaywrightError):
        browser.close()
