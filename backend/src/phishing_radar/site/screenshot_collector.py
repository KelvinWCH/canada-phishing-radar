import logging
from collections.abc import Callable, Iterable
from typing import Final

from phishing_radar.evidence.models.evidence import CaptureId
from phishing_radar.site.published_candidate import PublishedCandidate
from phishing_radar.site.site_file_writer import SCREENSHOT_FOLDER_NAME

type ScreenshotReader = Callable[[CaptureId], bytes | None]

type ScreenshotWriter = Callable[[str, bytes], None]

PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"
MAX_SCREENSHOT_WIDTH: Final = 1280
MAX_SCREENSHOT_HEIGHT: Final = 800
_HEADER_CHUNK_TYPE: Final = b"IHDR"
_HEADER_CHUNK_TYPE_SLICE: Final = slice(12, 16)
_WIDTH_SLICE: Final = slice(16, 20)
_HEIGHT_SLICE: Final = slice(20, 24)
_LOGGER: Final = logging.getLogger(__name__)


def screenshot_file_name(capture_id: CaptureId) -> str:
    """The screenshot's name in the site's screenshots folder: ``<capture_id>.png``."""
    return f"{capture_id}.png"


def screenshot_path(capture_id: CaptureId) -> str:
    """The relative path that ``PageFacts.screenshot`` holds: ``screenshots/<capture_id>.png``."""
    return f"{SCREENSHOT_FOLDER_NAME}/{screenshot_file_name(capture_id)}"


class ScreenshotCollector:
    """Publishes our own sandbox's screenshots for published candidates whose page record has a capture."""

    def __init__(self, read_screenshot_png: ScreenshotReader) -> None:
        self._read_screenshot_png = read_screenshot_png

    def collect(
        self,
        candidates: Iterable[PublishedCandidate],
        *,
        published_file_names: frozenset[str],
        write_screenshot_png: ScreenshotWriter,
    ) -> frozenset[CaptureId]:
        held_capture_ids: set[CaptureId] = set()
        for capture_id in sorted(_capture_ids(candidates)):
            file_name = screenshot_file_name(capture_id)
            if file_name in published_file_names:
                held_capture_ids.add(capture_id)
                continue
            png_bytes = self._read_screenshot_png(capture_id)
            if png_bytes is None:
                continue
            if _is_publishable_png(png_bytes):
                write_screenshot_png(file_name, png_bytes)
                held_capture_ids.add(capture_id)
            else:
                _LOGGER.warning("Skipped screenshot %s: not a PNG of at most 1280x800", capture_id)
        return frozenset(held_capture_ids)


def _capture_ids(candidates: Iterable[PublishedCandidate]) -> set[CaptureId]:
    return {capture_id for candidate in candidates if (capture_id := _capture_id(candidate)) is not None}


def _capture_id(candidate: PublishedCandidate) -> CaptureId | None:
    page = candidate.evidence.page if candidate.evidence is not None else None
    return page.capture_id if page is not None else None


def _is_publishable_png(png_bytes: bytes) -> bool:
    if not png_bytes.startswith(PNG_SIGNATURE) or png_bytes[_HEADER_CHUNK_TYPE_SLICE] != _HEADER_CHUNK_TYPE:
        return False
    width = int.from_bytes(png_bytes[_WIDTH_SLICE], "big")
    height = int.from_bytes(png_bytes[_HEIGHT_SLICE], "big")
    return 0 < width <= MAX_SCREENSHOT_WIDTH and 0 < height <= MAX_SCREENSHOT_HEIGHT
