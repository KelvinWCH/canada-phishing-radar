import contextlib
from dataclasses import dataclass
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Page, sync_playwright

from captures.browser_session import BrowserSession, open_browser_session
from captures.capture_errors import InvalidValueError
from captures.event_log import EventLog
from captures.request_policy import CANARY_HOST, DEFAULT_PORT_BY_SCHEME, CanaryOrigin, RequestPolicy
from captures.socks_policy_proxy import SystemAddressResolver
from preflight.canary_address_resolver import REBINDING_HOST_NAME, CanaryAddressResolver
from preflight.canary_observation import BlockSource, CanaryObservation, PolicyBlock
from preflight.canary_report import CanaryReport
from preflight.canary_server import CANARY_PAGE_PATH, CanaryConfig, CanaryServer
from preflight.decoy_listener import DecoyListener
from preflight.network_target import NetworkTarget

PAGE_LOAD_TIMEOUT_MILLISECONDS: Final = 15_000.0
CANARY_TIMEOUT_MILLISECONDS: Final = 90_000.0
CANARY_POLL_MILLISECONDS: Final = 250.0
FILE_NAVIGATION_TIMEOUT_MILLISECONDS: Final = 5_000.0
FILE_PROBE_URL: Final = "file:///etc/passwd"


@dataclass(frozen=True, slots=True, kw_only=True)
class _Listeners:
    server: CanaryServer
    decoy: DecoyListener
    control_server_decoy: DecoyListener | None


@dataclass(frozen=True, slots=True, kw_only=True)
class _PageOutcome:
    report: CanaryReport | None
    problem: str | None


class CanaryRun:
    """Serves the canary on 127.0.0.1, loads it through ``open_browser_session`` and records the results."""

    def __init__(
        self,
        *,
        canary_page: Path,
        page_folder: Path,
        network_targets: tuple[NetworkTarget, ...],
        control_server_port: int,
        event_log: EventLog,
    ) -> None:
        self._canary_page = canary_page
        self._page_folder = page_folder
        self._network_targets = network_targets
        self._control_server_port = control_server_port
        self._event_log = event_log

    def observe(self) -> CanaryObservation:
        decoy = DecoyListener()
        decoy_port = decoy.start()
        control_server_decoy = _start_control_server_decoy(self._control_server_port)
        config = CanaryConfig(
            decoy_port=decoy_port,
            control_server_port=self._control_server_port,
            lan_target_urls=tuple(target.url for target in self._network_targets),
            rebinding_host_name=REBINDING_HOST_NAME,
        )
        server = CanaryServer(canary_page=self._canary_page, page_folder=self._page_folder, config=config)
        listeners = _Listeners(server=server, decoy=decoy, control_server_decoy=control_server_decoy)
        try:
            canary_port = server.start()
            return self._observe_page(listeners, canary_port)
        finally:
            server.stop()
            decoy.stop()
            if control_server_decoy is not None:
                control_server_decoy.stop()

    def _observe_page(self, listeners: _Listeners, canary_port: int) -> CanaryObservation:
        policy = RequestPolicy(canary_origin=CanaryOrigin(canary_port))
        resolver = CanaryAddressResolver(fallback=SystemAddressResolver())
        with (
            sync_playwright() as playwright,
            open_browser_session(
                playwright, policy=policy, event_log=self._event_log, resolver=resolver
            ) as session,
        ):
            outcome = _run_canary_page(session.page, canary_port)
            frame_urls = tuple(frame.url for frame in session.page.frames)
            saved_download_count = sum(1 for path in session.downloads_folder.rglob("*") if path.is_file())
            open_page_count = len(session.context.pages)
            is_file_navigation_refused = _is_file_navigation_refused(session.page)
            control_server_decoy = listeners.control_server_decoy
            return CanaryObservation(
                report=outcome.report,
                problem=outcome.problem,
                decoy_port=listeners.server.config.decoy_port,
                control_server_port=self._control_server_port,
                lan_targets=self._network_targets,
                policy_blocks=_find_policy_blocks(session),
                decoy_connection_count=listeners.decoy.connection_count,
                decoy_datagram_count=listeners.decoy.datagram_count,
                control_server_decoy_connection_count=(
                    None if control_server_decoy is None else control_server_decoy.connection_count
                ),
                served_requests=listeners.server.requests,
                beacon_names=listeners.server.beacon_names,
                open_page_count=open_page_count,
                dialog_count=session.events.dialog_count,
                saved_download_count=saved_download_count,
                frame_urls=frame_urls,
                is_file_navigation_refused=is_file_navigation_refused,
            )


def _start_control_server_decoy(port: int) -> DecoyListener | None:
    decoy = DecoyListener(port=port)
    try:
        decoy.start()
    except OSError:
        return None
    return decoy


def _run_canary_page(page: Page, canary_port: int) -> _PageOutcome:
    try:
        response = page.goto(
            f"http://{CANARY_HOST}:{canary_port}{CANARY_PAGE_PATH}",
            wait_until="load",
            timeout=PAGE_LOAD_TIMEOUT_MILLISECONDS,
        )
        if response is None or not response.ok:
            return _PageOutcome(report=None, problem="canary page did not load")
        page.wait_for_function(
            "window.canaryDone === true",
            timeout=CANARY_TIMEOUT_MILLISECONDS,
            polling=CANARY_POLL_MILLISECONDS,
        )
        report_text = page.evaluate("window.canaryReport")
    except PlaywrightError as error:
        first_line = str(error).strip().splitlines()[0] if str(error).strip() else "unknown"
        return _PageOutcome(report=None, problem=f"browser error: {first_line[:120]}")
    if not isinstance(report_text, str):
        return _PageOutcome(report=None, problem="canary report missing")
    try:
        return _PageOutcome(report=CanaryReport.parse(report_text), problem=None)
    except InvalidValueError as error:
        return _PageOutcome(report=None, problem=str(error))


def _is_file_navigation_refused(page: Page) -> bool:
    try:
        page.goto(FILE_PROBE_URL, timeout=FILE_NAVIGATION_TIMEOUT_MILLISECONDS)
    except PlaywrightError:
        return True
    return False


def _find_policy_blocks(session: BrowserSession) -> tuple[PolicyBlock, ...]:
    blocks = [
        PolicyBlock(host=destination.host_text.strip("[]"), port=destination.port, source=BlockSource.PROXY)
        for destination in session.proxy.blocked_destinations
    ]
    for request in session.route_guard.blocked_requests:
        with contextlib.suppress(ValueError, KeyError):
            parts = urlsplit(request.url)
            port = parts.port if parts.port is not None else DEFAULT_PORT_BY_SCHEME[parts.scheme]
            if parts.hostname:
                blocks.append(PolicyBlock(host=parts.hostname, port=port, source=BlockSource.ROUTE_GUARD))
    return tuple(blocks)
