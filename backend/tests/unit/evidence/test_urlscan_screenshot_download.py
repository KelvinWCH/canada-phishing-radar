import io
from typing import Final

import pytest
from PIL import Image
from PIL.PngImagePlugin import PngInfo

from phishing_radar.common.models.errors import InvalidValueError, RateLimitedError, SourceUnavailableError
from phishing_radar.evidence.request_pacer import RequestPacer
from phishing_radar.evidence.screenshot_image import ScreenshotImage
from phishing_radar.evidence.urlscan_screenshot_download import UrlscanScreenshotDownload
from tests.examples.sandbox_files import encode_png, make_jpeg, make_png
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_http_client import FakeHttpClient

SCAN_ID: Final = "0b9e6f43-7a51-4c2e-9d3a-2f6f0f1e8a11"
OTHER_SCAN_ID: Final = "0b9e6f43-7a51-4c2e-9d3a-2f6f0f1e8a12"
SCREENSHOT_URL: Final = f"https://urlscan.io/screenshots/{SCAN_ID}.png"
OTHER_SCREENSHOT_URL: Final = f"https://urlscan.io/screenshots/{OTHER_SCAN_ID}.png"


class Setup:
    """A download wired to a fake client and a pacer whose sleeps move a fake clock."""

    def __init__(self) -> None:
        self.clock = FakeClock()
        self.slept_seconds: list[float] = []
        self.http_client = FakeHttpClient()
        self.download = UrlscanScreenshotDownload(
            self.http_client, RequestPacer(self.clock, self._sleep, min_interval_seconds=2.0)
        )

    def _sleep(self, seconds: float) -> None:
        self.slept_seconds.append(seconds)
        self.clock.advance(seconds)


def _png_with_comment(width: int, height: int, comment: str) -> bytes:
    text = PngInfo()
    text.add_text("Comment", comment)
    buffer = io.BytesIO()
    Image.open(io.BytesIO(make_png(width, height))).save(buffer, format="PNG", pnginfo=text)
    return buffer.getvalue()


def test_a_screenshot_comes_back_as_its_pixels_alone() -> None:
    setup = Setup()
    setup.http_client.add_response(SCREENSHOT_URL, _png_with_comment(1600, 1200, "scanned for a test"))

    png_bytes = setup.download.fetch_screenshot(SCAN_ID)

    screenshot = ScreenshotImage.parse(png_bytes, max_width=1600, max_height=1200)
    assert (screenshot.width, screenshot.height) == (1600, 1200)
    assert b"scanned for a test" not in png_bytes
    assert setup.http_client.requested_urls == [SCREENSHOT_URL]


def test_downloads_are_spaced_out() -> None:
    setup = Setup()
    setup.http_client.add_response(SCREENSHOT_URL, make_png())
    setup.http_client.add_response(OTHER_SCREENSHOT_URL, make_png())

    setup.download.fetch_screenshot(SCAN_ID)
    setup.download.fetch_screenshot(OTHER_SCAN_ID)

    assert setup.slept_seconds == [pytest.approx(2.0)]


def test_only_a_scan_id_is_accepted() -> None:
    setup = Setup()

    with pytest.raises(InvalidValueError, match="scan id"):
        setup.download.fetch_screenshot("../api/v1/search")
    assert setup.http_client.requested_urls == []


def test_http_429_is_a_rate_limit() -> None:
    setup = Setup()
    setup.http_client.add_response(SCREENSHOT_URL, b"", status_code=429)

    with pytest.raises(RateLimitedError):
        setup.download.fetch_screenshot(SCAN_ID)


@pytest.mark.parametrize(
    ("body", "status_code"),
    [
        pytest.param(b"not found", 404, id="no-screenshot"),
        pytest.param(make_jpeg(), 200, id="not-a-png"),
        pytest.param(encode_png(Image.new("RGB", (1601, 1200))), 200, id="too-large"),
    ],
)
def test_a_missing_or_unusable_screenshot_is_unavailable(body: bytes, status_code: int) -> None:
    setup = Setup()
    setup.http_client.add_response(SCREENSHOT_URL, body, status_code=status_code)

    with pytest.raises(SourceUnavailableError, match=SCAN_ID):
        setup.download.fetch_screenshot(SCAN_ID)
