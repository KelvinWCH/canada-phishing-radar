from datetime import UTC, datetime, timedelta

import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.public_site.models.public_screenshot import (
    PublicScreenshot,
    find_public_screenshot_key,
    find_site_screenshot_path,
    is_public_screenshot_key,
    sort_newest_first,
)

CAPTURED_AT = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


def test_the_public_key_of_a_lan_screenshot_is_its_webp() -> None:
    assert (
        find_public_screenshot_key("screenshots/0123456789abcdef.png") == "screenshots/0123456789abcdef.webp"
    )
    assert (
        find_site_screenshot_path("screenshots/0123456789abcdef.webp") == "screenshots/0123456789abcdef.png"
    )


@pytest.mark.parametrize(
    "path", ["screenshots/x.png", "screenshots/ab.webp", "screenshots/../a.png", "a/0123.png", "0123.png"]
)
def test_find_public_screenshot_key_refuses_anything_but_a_lan_screenshot(path: str) -> None:
    assert find_public_screenshot_key(path) is None


@pytest.mark.parametrize(
    "key", ["screenshots/ab.png", "screenshots/x.webp", "screenshots/ab.webp/x", "ab.webp"]
)
def test_find_site_screenshot_path_refuses_anything_but_a_public_screenshot(key: str) -> None:
    assert find_site_screenshot_path(key) is None
    assert not is_public_screenshot_key(key)


def test_public_screenshot_refuses_a_bad_key_or_a_naive_capture_time() -> None:
    with pytest.raises(InvalidValueError):
        PublicScreenshot(key="screenshots/ab.png", captured_at=None)
    with pytest.raises(InvalidValueError):
        PublicScreenshot(key="screenshots/ab.webp", captured_at=datetime(2026, 12, 1))  # noqa: DTZ001


def test_sort_newest_first_puts_untimed_screenshots_last_and_ties_in_key_order() -> None:
    older = PublicScreenshot(key="screenshots/01.webp", captured_at=CAPTURED_AT)
    newer_b = PublicScreenshot(key="screenshots/0b.webp", captured_at=CAPTURED_AT + timedelta(hours=1))
    newer_a = PublicScreenshot(key="screenshots/0a.webp", captured_at=CAPTURED_AT + timedelta(hours=1))
    untimed_f = PublicScreenshot(key="screenshots/ff.webp", captured_at=None)
    untimed_0 = PublicScreenshot(key="screenshots/00.webp", captured_at=None)

    ordered = sort_newest_first(iter([untimed_f, older, newer_b, untimed_0, newer_a]))

    assert ordered == [newer_a, newer_b, older, untimed_0, untimed_f]
