from collections.abc import Mapping
from dataclasses import dataclass
from typing import override

from phishing_radar.common.models.url import Url
from phishing_radar.http.interfaces.http_client import HttpClient, HttpResponse
from tests.fakes.fake_http_client import FakeHttpClient


@dataclass(frozen=True, slots=True, kw_only=True)
class RecordedRequest:
    """One GET request as the lookup sent it."""

    url_text: str
    headers: Mapping[str, str]
    use_cache: bool


class RecordingHttpClient(HttpClient):
    """Delegates to a FakeHttpClient and keeps every request's headers and ``use_cache`` flag."""

    def __init__(self) -> None:
        self.canned = FakeHttpClient()
        self.requests: list[RecordedRequest] = []

    @override
    def get(
        self, url: Url, *, max_bytes: int, headers: Mapping[str, str] | None = None, use_cache: bool = False
    ) -> HttpResponse:
        self.requests.append(
            RecordedRequest(url_text=str(url), headers=dict(headers or {}), use_cache=use_cache)
        )
        return self.canned.get(url, max_bytes=max_bytes, headers=headers, use_cache=use_cache)

    def requested_url_texts(self) -> list[str]:
        return [request.url_text for request in self.requests]
