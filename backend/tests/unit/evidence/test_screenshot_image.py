import io
import struct
import zlib

import pytest
from PIL import Image
from PIL.PngImagePlugin import PngInfo

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.evidence.screenshot_image import MAX_SCREENSHOT_BYTES, PNG_SIGNATURE, ScreenshotImage
from tests.examples.sandbox_files import encode_png, make_jpeg, make_png

GOLDEN_PERCEPTUAL_HASH = "fff916969e989a00"


def _chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def _png_from_chunks(width: int, height: int, image_data: bytes) -> bytes:
    header = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return PNG_SIGNATURE + _chunk(b"IHDR", header) + _chunk(b"IDAT", image_data) + _chunk(b"IEND", b"")


def _gradient(width: int, height: int, *, is_increasing: bool) -> Image.Image:
    image = Image.new("L", (width, height))
    image.putdata(
        [
            (x * 255 // (width - 1)) if is_increasing else 255 - (x * 255 // (width - 1))
            for _ in range(height)
            for x in range(width)
        ]
    )
    return image


def test_parse_accepts_a_real_png_within_the_limits() -> None:
    png_bytes = make_png(1280, 800)

    screenshot = ScreenshotImage.parse(png_bytes)

    assert (screenshot.width, screenshot.height) == (1280, 800)
    assert screenshot.png_bytes == png_bytes
    assert len(screenshot.perceptual_hash) == 16
    assert int(screenshot.perceptual_hash, 16) >= 0


@pytest.mark.parametrize(("width", "height"), [(1281, 800), (1280, 801), (4000, 10)])
def test_parse_rejects_screenshots_larger_than_1280_by_800(width: int, height: int) -> None:
    with pytest.raises(InvalidValueError):
        ScreenshotImage.parse(encode_png(Image.new("RGB", (width, height))))


def test_parse_takes_larger_limits_for_other_sources_screenshots() -> None:
    png_bytes = make_png(1600, 1200)

    screenshot = ScreenshotImage.parse(png_bytes, max_width=1600, max_height=1200)

    assert (screenshot.width, screenshot.height) == (1600, 1200)
    with pytest.raises(InvalidValueError):
        ScreenshotImage.parse(encode_png(Image.new("RGB", (1601, 1200))), max_width=1600, max_height=1200)


def test_parse_rejects_files_over_5_mb_before_decoding() -> None:
    with pytest.raises(InvalidValueError):
        ScreenshotImage.parse(PNG_SIGNATURE + b"\x00" * MAX_SCREENSHOT_BYTES)


@pytest.mark.parametrize(
    "not_a_png",
    [b"", b"<html><body>hello</body></html>", b"GIF89a" + b"\x00" * 64, make_jpeg()],
)
def test_parse_rejects_files_that_are_not_png(not_a_png: bytes) -> None:
    with pytest.raises(InvalidValueError):
        ScreenshotImage.parse(not_a_png)


def test_parse_rejects_damaged_pngs() -> None:
    good = make_png(64, 40)
    flipped = bytearray(good)
    flipped[len(good) // 2] ^= 0xFF
    damaged_pngs = [
        PNG_SIGNATURE + b"junk" * 20,
        good[: len(good) // 2],
        bytes(flipped),
        _png_from_chunks(16, 16, b"garbage" * 10),
        _png_from_chunks(16, 16, zlib.compress(b"\x00" * 10)),
    ]

    for damaged_png in damaged_pngs:
        with pytest.raises(InvalidValueError):
            ScreenshotImage.parse(damaged_png)


def test_parse_rejects_a_decompression_bomb_header_without_decoding_it() -> None:
    bomb = _png_from_chunks(100_000, 100_000, zlib.compress(b"\x00" * 1000))

    with pytest.raises(InvalidValueError):
        ScreenshotImage.parse(bomb)


@pytest.mark.parametrize("mode", ["L", "LA", "P", "RGBA", "I;16", "1"])
def test_parse_hashes_every_png_color_mode(mode: str) -> None:
    screenshot = ScreenshotImage.parse(encode_png(Image.new(mode, (40, 30))))

    assert screenshot.perceptual_hash == "0000000000000000"


def test_encode_pixels_only_keeps_the_pixels_and_leaves_everything_else_behind() -> None:
    original = _gradient(90, 80, is_increasing=True).convert("RGB")
    extras = PngInfo()
    extras.add_text("Comment", "hidden-note")
    buffer = io.BytesIO()
    original.save(buffer, format="PNG", pnginfo=extras, icc_profile=b"hidden-profile", dpi=(300, 300))
    carrying_extras = buffer.getvalue() + b"hidden-trailer"

    clean_png = ScreenshotImage.parse(carrying_extras).encode_pixels_only()

    for hidden in (b"hidden-note", b"tEXt", b"iCCP", b"pHYs", b"hidden-trailer"):
        assert hidden not in clean_png
    with Image.open(io.BytesIO(clean_png)) as clean:
        assert (clean.format, clean.mode, clean.size) == ("PNG", "RGB", original.size)
        assert clean.tobytes() == original.tobytes()


@pytest.mark.parametrize("mode", ["L", "LA", "P", "RGBA", "I;16", "1"])
def test_encode_pixels_only_writes_rgb_or_rgba_for_every_color_mode(mode: str) -> None:
    clean_png = ScreenshotImage.parse(encode_png(Image.new(mode, (40, 30)))).encode_pixels_only()

    with Image.open(io.BytesIO(clean_png)) as clean:
        assert clean.mode == ("RGBA" if mode in {"LA", "RGBA"} else "RGB")
        assert clean.size == (40, 30)


def test_encode_pixels_only_keeps_palette_transparency() -> None:
    palette_image = Image.new("P", (40, 30), 0)
    buffer = io.BytesIO()
    palette_image.save(buffer, format="PNG", transparency=0)

    clean_png = ScreenshotImage.parse(buffer.getvalue()).encode_pixels_only()

    with Image.open(io.BytesIO(clean_png)) as clean:
        assert clean.mode == "RGBA"
        assert clean.getpixel((0, 0)) == (0, 0, 0, 0)


def test_perceptual_hash_follows_brightness_from_left_to_right() -> None:
    brighter_to_the_right = ScreenshotImage.parse(encode_png(_gradient(90, 80, is_increasing=True)))
    darker_to_the_right = ScreenshotImage.parse(encode_png(_gradient(90, 80, is_increasing=False)))

    assert brighter_to_the_right.perceptual_hash == "ffffffffffffffff"
    assert darker_to_the_right.perceptual_hash == "0000000000000000"


def test_perceptual_hash_is_stable() -> None:
    first = ScreenshotImage.parse(make_png())
    with Image.open(io.BytesIO(make_png())) as image:
        recompressed = encode_png(image, compress_level=9)
    second = ScreenshotImage.parse(recompressed)

    assert second.png_bytes != first.png_bytes
    assert second.perceptual_hash == first.perceptual_hash == GOLDEN_PERCEPTUAL_HASH


def test_perceptual_hash_ignores_the_screenshot_size() -> None:
    assert ScreenshotImage.parse(make_png(1280, 800)).perceptual_hash == GOLDEN_PERCEPTUAL_HASH


def test_perceptual_hash_tells_different_pages_apart() -> None:
    plain = ScreenshotImage.parse(make_png())
    shifted = ScreenshotImage.parse(make_png(shade=128))

    assert plain.perceptual_hash != shifted.perceptual_hash
