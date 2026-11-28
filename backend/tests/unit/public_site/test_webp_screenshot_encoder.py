import io

import pytest
from PIL import Image, ImageCms

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.public_site.webp_screenshot_encoder import WebpScreenshotEncoder


def _png(
    size: tuple[int, int] = (1280, 800), mode: str = "RGB", *, icc_profile: bytes | None = None
) -> bytes:
    image = Image.new(mode, size, "white" if mode != "P" else 0)
    for left in range(0, size[0], 80):
        image.paste("navy" if mode != "P" else 1, (left, 0, left + 40, size[1] // 2))
    buffer = io.BytesIO()
    if icc_profile is None:
        image.save(buffer, format="PNG")
    else:
        image.save(buffer, format="PNG", icc_profile=icc_profile)
    return buffer.getvalue()


def test_encode_gives_a_smaller_webp_of_the_same_size_in_pixels() -> None:
    png_bytes = _png()

    webp_bytes = WebpScreenshotEncoder().encode(png_bytes)

    with Image.open(io.BytesIO(webp_bytes)) as webp:
        assert webp.format == "WEBP"
        assert webp.size == (1280, 800)
    assert len(webp_bytes) < len(png_bytes)


@pytest.mark.parametrize("mode", ["RGBA", "P", "L"])
def test_encode_takes_pngs_of_any_color_mode(mode: str) -> None:
    webp_bytes = WebpScreenshotEncoder().encode(_png((320, 200), mode))

    with Image.open(io.BytesIO(webp_bytes)) as webp:
        assert webp.mode == "RGB"


def test_encode_leaves_out_the_pngs_color_profile() -> None:
    profile = ImageCms.ImageCmsProfile(ImageCms.createProfile("sRGB")).tobytes()

    webp_bytes = WebpScreenshotEncoder().encode(_png((320, 200), icc_profile=profile))

    with Image.open(io.BytesIO(webp_bytes)) as webp:
        assert "icc_profile" not in webp.info
    assert b"ICCP" not in webp_bytes


@pytest.mark.parametrize("size", [(1281, 800), (1280, 801)])
def test_encode_refuses_a_png_larger_than_a_screenshot(size: tuple[int, int]) -> None:
    with pytest.raises(InvalidValueError, match="larger than 1280x800"):
        WebpScreenshotEncoder().encode(_png(size))


@pytest.mark.parametrize("not_png", [b"", b"GIF89a", b"\x89PNG\r\n\x1a\n" + b"\x00" * 40])
def test_encode_refuses_anything_but_a_readable_png(not_png: bytes) -> None:
    with pytest.raises(InvalidValueError, match="PNG"):
        WebpScreenshotEncoder().encode(not_png)


@pytest.mark.parametrize("quality", [0, 101])
def test_encoder_refuses_a_quality_outside_1_to_100(quality: int) -> None:
    with pytest.raises(InvalidValueError):
        WebpScreenshotEncoder(quality=quality)


def test_a_lower_quality_gives_fewer_bytes() -> None:
    noise = Image.effect_noise((320, 200), 64).convert("RGB")
    buffer = io.BytesIO()
    noise.save(buffer, format="PNG")

    low_quality = WebpScreenshotEncoder(quality=30).encode(buffer.getvalue())
    high_quality = WebpScreenshotEncoder(quality=95).encode(buffer.getvalue())

    assert len(low_quality) < len(high_quality)
