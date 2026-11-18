from datetime import UTC, datetime, timedelta
from typing import Final

from phishing_radar.public_site.models.public_file import PublicFile
from phishing_radar.public_site.models.public_screenshot import PublicScreenshot
from phishing_radar.public_site.models.public_site_file_set import PublicSiteFileSet

JSON_CONTENT_TYPE: Final = "application/json; charset=utf-8"
DATA_CACHE_CONTROL: Final = "public, max-age=60"
SCREENSHOT_KEY: Final = "screenshots/0123456789abcdef.webp"
OTHER_SCREENSHOT_KEY: Final = "screenshots/fedcba9876543210.webp"
FIRST_CAPTURED_AT: Final = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def make_json_file(key: str, text: str = '{"a":1}') -> PublicFile:
    """A JSON public file holding ``text``."""
    return PublicFile(
        key=key, body=text.encode("utf-8"), content_type=JSON_CONTENT_TYPE, cache_control=DATA_CACHE_CONTROL
    )


def make_screenshot(key: str = SCREENSHOT_KEY, *, size_bytes: int | None = None) -> PublicFile:
    """A WebP public file under ``key``, ``size_bytes`` long when given."""
    body = b"RIFF\x00\x00\x00\x00WEBP" + key.encode("ascii")
    if size_bytes is not None:
        body = body[:size_bytes].ljust(size_bytes, b"\x00")
    return PublicFile(
        key=key, body=body, content_type="image/webp", cache_control="public, max-age=31536000, immutable"
    )


def make_screenshot_key(index: int) -> str:
    """A screenshot key of its own for each ``index``."""
    return f"screenshots/{index:016x}.webp"


def make_hourly_screenshots(count: int) -> list[PublicScreenshot]:
    """``count`` screenshots captured an hour apart, the one of ``make_screenshot_key(0)`` first."""
    return [
        PublicScreenshot(
            key=make_screenshot_key(index), captured_at=FIRST_CAPTURED_AT + timedelta(hours=index)
        )
        for index in range(count)
    ]


def make_file_set(
    *,
    manifest_text: str = '{"m":1}',
    overview_text: str = '{"o":1}',
    screenshot_keys: frozenset[str] = frozenset(),
) -> PublicSiteFileSet:
    """A publish with a manifest, an overview and a candidates file."""
    return PublicSiteFileSet(
        manifest=make_json_file("manifest.json", manifest_text),
        data_files=(
            make_json_file("overview.json", overview_text),
            make_json_file("candidates.json", '{"c":1}'),
        ),
        screenshot_keys=screenshot_keys,
    )
