import os
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final, override

from playwright.sync_api import Error as PlaywrightError

from captures.clock import Clock
from captures.event_log import EventLog
from captures.request_policy import IpAddress
from captures.socks_policy_proxy import AddressResolver

START: Final = datetime(2026, 12, 9, 6, 0, 0, tzinfo=UTC)


class FakeClock(Clock):
    """A clock that only moves when the test says so."""

    def __init__(self, *, now: datetime = START, monotonic_seconds: float = 1000.0) -> None:
        self._now = now
        self._monotonic_seconds = monotonic_seconds

    @override
    def now(self) -> datetime:
        return self._now

    @override
    def monotonic_seconds(self) -> float:
        return self._monotonic_seconds

    def advance(self, seconds: float) -> None:
        self._now += timedelta(seconds=seconds)
        self._monotonic_seconds += seconds


class FakeAddressResolver(AddressResolver):
    """Resolves only the names it was given; everything else doesn't resolve."""

    def __init__(self, address_by_name: Mapping[str, list[IpAddress]]) -> None:
        self._address_by_name = address_by_name

    @override
    def resolve(self, host_name: str, port: int) -> list[IpAddress]:
        return list(self._address_by_name.get(host_name, []))


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeRequest:
    """A browser request, as the route guard reads it."""

    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    is_navigation: bool = False

    def is_navigation_request(self) -> bool:
        return self.is_navigation


class FakeRoute:
    """A request held for the route guard: it remembers what the guard did, and its page may have closed."""

    def __init__(self, request: FakeRequest, *, has_page_closed: bool = False) -> None:
        self._request = request
        self._has_page_closed = has_page_closed
        self.has_continued = False
        self.abort_error_code: str | None = None

    @property
    def request(self) -> FakeRequest:
        return self._request

    def continue_(self) -> None:
        self._raise_if_page_closed()
        self.has_continued = True

    def abort(self, error_code: str | None = None) -> None:
        self._raise_if_page_closed()
        self.abort_error_code = error_code or "failed"

    def _raise_if_page_closed(self) -> None:
        if self._has_page_closed:
            raise PlaywrightError("Target page, context or browser has been closed")


@dataclass(kw_only=True)
class FakeNavigationRequest:
    """A request a navigation made, and the redirect status its answer had, if it was redirected."""

    url: str
    redirected_from: "FakeNavigationRequest | None" = None
    redirect_status: int | None = None

    def response(self) -> "FakeNavigationResponse | None":
        if self.redirect_status is None:
            return None
        return FakeNavigationResponse(status=self.redirect_status, request=self)


@dataclass(frozen=True, slots=True, kw_only=True)
class FakeNavigationResponse:
    """The answer to one of a navigation's requests."""

    status: int
    request: FakeNavigationRequest


def make_navigation_response(
    final_url: str, *, redirects: Sequence[tuple[str, int | None]] = ()
) -> FakeNavigationResponse:
    """The 200 response a navigation ended with, after the server's ``(url, status)`` redirects in order."""
    previous: FakeNavigationRequest | None = None
    for url, status in redirects:
        previous = FakeNavigationRequest(url=url, redirected_from=previous, redirect_status=status)
    return FakeNavigationResponse(
        status=200, request=FakeNavigationRequest(url=final_url, redirected_from=previous)
    )


def make_route(
    url: str, *, is_navigation: bool = False, headers: Mapping[str, str] | None = None
) -> FakeRoute:
    """A held request for the URL: a file the page loads, unless ``is_navigation``."""
    return FakeRoute(FakeRequest(url=url, headers=headers or {}, is_navigation=is_navigation))


@contextmanager
def open_log_file(path: Path, clock: Clock) -> Iterator[EventLog]:
    """An event log writing into a file, closed afterwards."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        yield EventLog(clock=clock, file_descriptor=descriptor)
    finally:
        os.close(descriptor)
