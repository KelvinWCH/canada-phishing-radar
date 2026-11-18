from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError

MAX_REDIRECT_STEPS: Final = 10
REDIRECT_STATUSES: Final = frozenset({301, 302, 303, 307, 308})


class RedirectMethod(StrEnum):
    """Who moved the browser on: the server, before it sent any page, or a page the browser had shown."""

    HTTP = "http"
    PAGE = "page"


@dataclass(frozen=True, slots=True, kw_only=True)
class RedirectStep:
    """One move on the way to the captured page: the domain name it led to, and how it was made."""

    domain_name: DomainName
    method: RedirectMethod
    http_status: int | None

    def __post_init__(self) -> None:
        if self.method is RedirectMethod.HTTP and self.http_status not in REDIRECT_STATUSES:
            raise InvalidValueError("an http redirect step has a redirect status")
        if self.method is RedirectMethod.PAGE and self.http_status is not None:
            raise InvalidValueError("a page redirect step has no status")
