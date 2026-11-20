import re
from http import HTTPStatus
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError, RateLimitedError, SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.request_pacer import RequestPacer
from phishing_radar.evidence.screenshot_image import MAX_SCREENSHOT_BYTES, ScreenshotImage
from phishing_radar.http.interfaces.http_client import HttpClient

URLSCAN_SCREENSHOT_URL_PREFIX: Final = "https://urlscan.io/screenshots/"
URLSCAN_SCREENSHOT_MAX_WIDTH: Final = 1600
URLSCAN_SCREENSHOT_MAX_HEIGHT: Final = 1200
_SCAN_ID_PATTERN: Final = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


class UrlscanScreenshotDownload:
    """Fetches ``urlscan.io/screenshots/<scan id>.png`` and keeps only its checked pixels."""

    def __init__(self, http_client: HttpClient, pacer: RequestPacer) -> None:
        self._http_client = http_client
        self._pacer = pacer

    def fetch_screenshot(self, scan_id: str) -> bytes:
        if not _SCAN_ID_PATTERN.fullmatch(scan_id):
            raise InvalidValueError(f"not a urlscan.io scan id: {scan_id!r}")
        url = Url.parse(f"{URLSCAN_SCREENSHOT_URL_PREFIX}{scan_id}.png")
        self._pacer.wait_for_turn(url.host)
        response = self._http_client.get(url, max_bytes=MAX_SCREENSHOT_BYTES)
        if response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
            raise RateLimitedError("urlscan.io answered HTTP 429")
        if response.status_code != HTTPStatus.OK:
            raise SourceUnavailableError(
                f"urlscan.io has no screenshot for scan {scan_id} (HTTP {response.status_code})"
            )
        try:
            screenshot = ScreenshotImage.parse(
                response.body,
                max_width=URLSCAN_SCREENSHOT_MAX_WIDTH,
                max_height=URLSCAN_SCREENSHOT_MAX_HEIGHT,
            )
        except InvalidValueError as error:
            raise SourceUnavailableError(f"urlscan.io's screenshot for scan {scan_id} is unusable") from error
        return screenshot.encode_pixels_only()
