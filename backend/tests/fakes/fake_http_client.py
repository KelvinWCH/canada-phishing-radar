from collections.abc import Mapping
from typing import override

from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.http.interfaces.http_client import HttpClient, HttpResponse


class FakeHttpClient(HttpClient):
    """Serves canned bodies or errors by exact URL text, and records every request."""

    def __init__(self) -> None:
        self._response_by_url: dict[str, HttpResponse] = {}
        self._error_by_url: dict[str, Exception] = {}
        self.requested_urls: list[str] = []

    def add_response(
        self, url_text: str, body: bytes, *, status_code: int = 200, content_type: str | None = None
    ) -> None:
        self._response_by_url[url_text] = HttpResponse(
            url=Url.parse(url_text), status_code=status_code, body=body, content_type=content_type
        )

    def add_error(self, url_text: str, error: Exception) -> None:
        self._error_by_url[url_text] = error

    @override
    def get(
        self, url: Url, *, max_bytes: int, headers: Mapping[str, str] | None = None, use_cache: bool = False
    ) -> HttpResponse:
        url_text = str(url)
        self.requested_urls.append(url_text)
        if url_text in self._error_by_url:
            raise self._error_by_url[url_text]
        response = self._response_by_url.get(url_text)
        if response is None:
            raise SourceUnavailableError(f"no canned response for {url.defanged()}")
        if len(response.body) > max_bytes:
            raise SourceUnavailableError(f"body over {max_bytes} bytes")
        return response
