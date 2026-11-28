import io
from typing import Final

from PIL import Image, UnidentifiedImageError

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.site.screenshot_collector import (
    MAX_SCREENSHOT_HEIGHT,
    MAX_SCREENSHOT_WIDTH,
    PNG_SIGNATURE,
)

DEFAULT_WEBP_QUALITY: Final = 80
WEBP_METHOD: Final = 4
_MIN_QUALITY: Final = 1
_MAX_QUALITY: Final = 100


class WebpScreenshotEncoder:
    """Encodes a screenshot PNG of at most 1280x800 as a lossy WebP of the same size in pixels."""

    def __init__(self, *, quality: int = DEFAULT_WEBP_QUALITY) -> None:
        if not _MIN_QUALITY <= quality <= _MAX_QUALITY:
            raise InvalidValueError(f"WebP quality must be from {_MIN_QUALITY} to {_MAX_QUALITY}")
        self._quality = quality

    def encode(self, png_bytes: bytes) -> bytes:
        if not png_bytes.startswith(PNG_SIGNATURE):
            raise InvalidValueError("the screenshot is not a PNG")
        try:
            with Image.open(io.BytesIO(png_bytes), formats=("PNG",)) as image:
                width, height = image.size
                if width > MAX_SCREENSHOT_WIDTH or height > MAX_SCREENSHOT_HEIGHT:
                    raise InvalidValueError(
                        f"the screenshot is {width}x{height}, larger than"
                        f" {MAX_SCREENSHOT_WIDTH}x{MAX_SCREENSHOT_HEIGHT}"
                    )
                pixels = image.convert("RGB")
        except (UnidentifiedImageError, OSError, ValueError) as error:
            raise InvalidValueError("the screenshot is not a readable PNG") from error
        output = io.BytesIO()
        pixels.save(output, format="WEBP", quality=self._quality, method=WEBP_METHOD)
        return output.getvalue()
