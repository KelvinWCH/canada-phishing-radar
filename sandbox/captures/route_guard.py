import threading
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Protocol
from urllib.parse import urlsplit

from playwright.sync_api import BrowserContext
from playwright.sync_api import Error as PlaywrightError

from captures.capture_errors import InvalidUrlError
from captures.capture_result import MAX_DOMAIN_NAME_LENGTH, MAX_LOADED_FROM_DOMAIN_NAMES
from captures.defanged_text import defang_url
from captures.event_log import CaptureEvent, EventLog
from captures.request_policy import BlockReason, RequestPolicy, parse_host

SERVICE_WORKER_HEADER: Final = "service-worker"
MAX_RECORDED_BLOCKS: Final = 500


class GuardedRequest(Protocol):
    """What the guard reads of a browser request."""

    @property
    def url(self) -> str: ...

    @property
    def headers(self) -> Mapping[str, str]: ...

    def is_navigation_request(self) -> bool: ...


class GuardedRoute(Protocol):
    """A request held until the guard lets it go ahead or aborts it."""

    @property
    def request(self) -> GuardedRequest: ...

    def continue_(self) -> None: ...

    def abort(self, error_code: str | None = None) -> None: ...


@dataclass(frozen=True, slots=True, kw_only=True)
class BlockedRequest:
    """A request the route guard aborted."""

    url: str
    reason: BlockReason
    is_navigation: bool


class RouteGuard:
    """Aborts every browser request the RequestPolicy refuses, and every service-worker script fetch."""

    def __init__(self, *, policy: RequestPolicy, event_log: EventLog) -> None:
        self._policy = policy
        self._event_log = event_log
        self._lock = threading.Lock()
        self._blocked_requests: list[BlockedRequest] = []
        self._loaded_from_domain_names: set[str] = set()

    def install(self, context: BrowserContext) -> None:
        context.route(_matches_every_url, self.handle)

    @property
    def blocked_requests(self) -> tuple[BlockedRequest, ...]:
        with self._lock:
            return tuple(self._blocked_requests)

    @property
    def loaded_from_domain_names(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._loaded_from_domain_names))

    def find_block_reason(self, request: GuardedRequest) -> BlockReason | None:
        reason = self._policy.find_block_reason_for_url(request.url)
        if reason is None and request.headers.get(SERVICE_WORKER_HEADER) == "script":
            return BlockReason.SERVICE_WORKER_SCRIPT
        return reason

    def handle(self, route: GuardedRoute) -> None:
        request = route.request
        reason = self.find_block_reason(request)
        try:
            if reason is None:
                route.continue_()
                self._note_loaded_from(request)
                return
            self._record(request, reason)
            route.abort("blockedbyclient")
        except PlaywrightError:
            return

    def _record(self, request: GuardedRequest, reason: BlockReason) -> None:
        is_navigation = request.is_navigation_request()
        with self._lock:
            if len(self._blocked_requests) < MAX_RECORDED_BLOCKS:
                self._blocked_requests.append(
                    BlockedRequest(url=request.url, reason=reason, is_navigation=is_navigation)
                )
        self._event_log.record(
            CaptureEvent.REQUEST_BLOCKED,
            url=defang_url(request.url),
            reason=reason,
            is_navigation=is_navigation,
        )

    def _note_loaded_from(self, request: GuardedRequest) -> None:
        if request.is_navigation_request():
            return
        domain_name = _find_domain_name(request.url)
        if domain_name is None:
            return
        with self._lock:
            if len(self._loaded_from_domain_names) < MAX_LOADED_FROM_DOMAIN_NAMES:
                self._loaded_from_domain_names.add(domain_name)


def _find_domain_name(url_text: str) -> str | None:
    try:
        hostname = urlsplit(url_text).hostname
        host = parse_host(hostname) if hostname else None
    except (ValueError, InvalidUrlError):
        return None
    if not isinstance(host, str) or len(host) > MAX_DOMAIN_NAME_LENGTH:
        return None
    return host


def _matches_every_url(url: str) -> bool:
    return True
