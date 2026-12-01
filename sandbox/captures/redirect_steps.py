from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Protocol
from urllib.parse import urlsplit

from captures.capture_errors import InvalidValueError
from captures.request_policy import ALLOWED_SCHEMES

MAX_REDIRECT_STEPS: Final = 10
MAX_HOST_LENGTH: Final = 253
REDIRECT_STATUSES: Final = frozenset({301, 302, 303, 307, 308})


class RedirectMethod(StrEnum):
    """Who moved the browser on: the server, before it sent any page, or the page itself."""

    HTTP = "http"
    PAGE = "page"


@dataclass(frozen=True, slots=True, kw_only=True)
class RedirectStep:
    """One move on the way to the captured page: the host it led to and how it was made."""

    host: str
    method: RedirectMethod
    status: int | None

    def __post_init__(self) -> None:
        if not 0 < len(self.host) <= MAX_HOST_LENGTH or not self.host.isascii():
            raise InvalidValueError(f"a redirect step's host must be 1 to {MAX_HOST_LENGTH} ASCII characters")
        if self.method is RedirectMethod.HTTP and self.status not in REDIRECT_STATUSES:
            raise InvalidValueError("an http redirect step has a 3xx redirect status")
        if self.method is RedirectMethod.PAGE and self.status is not None:
            raise InvalidValueError("a page redirect step has no status")

    def to_json_object(self) -> dict[str, str | int | None]:
        return {"host": self.host, "method": self.method.value, "status": self.status}


class NavigationResponse(Protocol):
    """The part of a Playwright response the recorder reads."""

    @property
    def status(self) -> int: ...

    @property
    def request(self) -> "NavigationRequest": ...


class NavigationRequest(Protocol):
    """The part of a Playwright request the recorder reads."""

    @property
    def url(self) -> str: ...

    @property
    def redirected_from(self) -> "NavigationRequest | None": ...

    def response(self) -> NavigationResponse | None: ...


class NavigatedFrame(Protocol):
    """The part of a Playwright frame the recorder reads."""

    @property
    def url(self) -> str: ...

    @property
    def parent_frame(self) -> "NavigatedFrame | None": ...


class NavigationRecorder:
    """Notes each new host the page's main frame shows a document from, in order."""

    def __init__(self) -> None:
        self._hosts: list[str] = []

    def note_navigation(self, frame: NavigatedFrame) -> None:
        if frame.parent_frame is not None:
            return
        host = _host_of(frame.url)
        if host is not None and (not self._hosts or self._hosts[-1] != host):
            self._hosts.append(host)

    def find_steps(self, response: NavigationResponse | None) -> tuple[RedirectStep, ...] | None:
        if response is None:
            return None
        page_steps = [
            RedirectStep(host=host, method=RedirectMethod.PAGE, status=None) for host in self._hosts[1:]
        ]
        return tuple([*_find_http_steps(response), *page_steps][:MAX_REDIRECT_STEPS])


def _find_http_steps(response: NavigationResponse) -> list[RedirectStep]:
    steps: list[RedirectStep] = []
    request = response.request
    previous = request.redirected_from
    while previous is not None and len(steps) < MAX_REDIRECT_STEPS * 2:
        redirect = previous.response()
        host = _host_of(request.url)
        if redirect is not None and redirect.status in REDIRECT_STATUSES and host is not None:
            steps.append(RedirectStep(host=host, method=RedirectMethod.HTTP, status=redirect.status))
        request = previous
        previous = request.redirected_from
    steps.reverse()
    return steps


def _host_of(url: str) -> str | None:
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme not in ALLOWED_SCHEMES or not host or not host.isascii() or len(host) > MAX_HOST_LENGTH:
        return None
    return host.lower()


def steps_to_json(steps: Sequence[RedirectStep] | None) -> list[dict[str, str | int | None]] | None:
    """The steps as ``result.json`` holds them, or ``None`` when they weren't recorded."""
    return None if steps is None else [step.to_json_object() for step in steps]
