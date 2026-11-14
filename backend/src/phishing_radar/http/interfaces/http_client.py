from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass

from phishing_radar.common.models.url import Url


@dataclass(frozen=True, slots=True, kw_only=True)
class HttpResponse:
    """A finished HTTP response whose body fit within the requested size limit."""

    url: Url
    status_code: int
    body: bytes
    content_type: str | None
    is_not_modified: bool = False


class HttpClient(ABC):
    """Makes GET requests with a generic User-Agent, timeouts, size limits and backoff."""

    @abstractmethod
    def get(
        self, url: Url, *, max_bytes: int, headers: Mapping[str, str] | None = None, use_cache: bool = False
    ) -> HttpResponse: ...
