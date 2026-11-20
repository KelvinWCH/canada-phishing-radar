import io
import struct
import zlib
from dataclasses import dataclass
from typing import Final, Self

import numpy as np
from PIL import Image

from phishing_radar.common.models.errors import InvalidValueError

MAX_SCREENSHOT_BYTES: Final = 5_000_000
MAX_SCREENSHOT_WIDTH: Final = 1280
MAX_SCREENSHOT_HEIGHT: Final = 800
PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"
PNG_FORMAT: Final = "PNG"
DHASH_SIZE: Final = 8
_DHASH_HEX_DIGITS: Final = DHASH_SIZE * DHASH_SIZE // 4
_TRANSPARENT_MODES: Final = frozenset({"RGBA", "RGBa", "LA", "La", "PA"})

_IMAGE_ERRORS: Final = (
    OSError,
    SyntaxError,
    ValueError,
    EOFError,
    struct.error,
    zlib.error,
    Image.DecompressionBombError,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class ScreenshotImage:
    """A screenshot PNG that decoded cleanly within the size limits."""

    png_bytes: bytes
    width: int
    height: int
    perceptual_hash: str

    @classmethod
    def parse(
        cls,
        png_bytes: bytes,
        *,
        max_width: int = MAX_SCREENSHOT_WIDTH,
        max_height: int = MAX_SCREENSHOT_HEIGHT,
    ) -> Self:
        if len(png_bytes) > MAX_SCREENSHOT_BYTES:
            raise InvalidValueError(f"screenshot is over {MAX_SCREENSHOT_BYTES} bytes")
        if not png_bytes.startswith(PNG_SIGNATURE):
            raise InvalidValueError("screenshot is not a PNG file")
        try:
            width, height = _check_header_and_chunks(png_bytes, max_width=max_width, max_height=max_height)
            perceptual_hash = _difference_hash(png_bytes)
        except _IMAGE_ERRORS as error:
            raise InvalidValueError("screenshot PNG is damaged") from error
        return cls(png_bytes=png_bytes, width=width, height=height, perceptual_hash=perceptual_hash)

    def encode_pixels_only(self) -> bytes:
        with Image.open(io.BytesIO(self.png_bytes), formats=[PNG_FORMAT]) as image:
            image.load()
            has_transparency = image.mode in _TRANSPARENT_MODES or "transparency" in image.info
            mode = "RGBA" if has_transparency else "RGB"
            pixels = Image.frombytes(mode, image.size, image.convert(mode).tobytes())
        output = io.BytesIO()
        pixels.save(output, format=PNG_FORMAT)
        return output.getvalue()


def _check_header_and_chunks(png_bytes: bytes, *, max_width: int, max_height: int) -> tuple[int, int]:
    with Image.open(io.BytesIO(png_bytes), formats=[PNG_FORMAT]) as image:
        if image.format != PNG_FORMAT:
            raise InvalidValueError("screenshot is not a PNG file")
        width, height = image.size
        if not (0 < width <= max_width and 0 < height <= max_height):
            raise InvalidValueError(f"screenshot must be at most {max_width}x{max_height} pixels")
        image.verify()
    return width, height


def _difference_hash(png_bytes: bytes) -> str:
    with Image.open(io.BytesIO(png_bytes), formats=[PNG_FORMAT]) as image:
        image.load()
        thumbnail = image.convert("L").resize((DHASH_SIZE + 1, DHASH_SIZE), Image.Resampling.LANCZOS)
    pixels = np.asarray(thumbnail, dtype=np.int16)
    is_brighter_than_left = pixels[:, 1:] > pixels[:, :-1]
    bits = "".join("1" if is_brighter else "0" for is_brighter in is_brighter_than_left.flatten().tolist())
    return f"{int(bits, 2):0{_DHASH_HEX_DIGITS}x}"
