from http import HTTPStatus
from typing import Final

from phishing_radar.common.models.errors import ConfigurationError, SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.http.interfaces.http_client import HttpClient

_USABLE_STATUS_CODES: Final = frozenset({HTTPStatus.OK, HTTPStatus.NOT_MODIFIED})


class FeedDownloader:
    """Downloads one feed file, reusing the cached copy when the server says it hasn't changed."""

    def __init__(self, *, http_client: HttpClient, feed_url: Url, max_bytes: int) -> None:
        if max_bytes < 1:
            raise ConfigurationError(f"max_bytes must be positive, got {max_bytes}")
        self._http_client = http_client
        self._feed_url = feed_url
        self._max_bytes = max_bytes

    @property
    def feed_url(self) -> Url:
        return self._feed_url

    def download(self) -> bytes:
        response = self._http_client.get(self._feed_url, max_bytes=self._max_bytes, use_cache=True)
        if response.status_code not in _USABLE_STATUS_CODES:
            raise SourceUnavailableError(f"HTTP {response.status_code} from feed {self._feed_url.defanged()}")
        return response.body
