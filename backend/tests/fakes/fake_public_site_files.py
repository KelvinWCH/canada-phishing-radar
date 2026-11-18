import dataclasses
from typing import override

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.public_site.interfaces.public_site_files import PublicSiteFiles
from phishing_radar.public_site.models.public_file import PublicFile
from phishing_radar.public_site.models.public_screenshot import PublicScreenshot
from phishing_radar.public_site.models.public_site_file_set import PublicSiteFileSet


class FakePublicSiteFiles(PublicSiteFiles):
    """Gives the file set, screenshots, screenshot files and ``live.json`` as a test set them."""

    def __init__(
        self,
        file_set: PublicSiteFileSet | None = None,
        *,
        screenshots: list[PublicScreenshot] | None = None,
        screenshot_by_key: dict[str, PublicFile] | None = None,
        live_activity_file: PublicFile | None = None,
    ) -> None:
        self.file_set = file_set
        self.fingerprint: str | None = None if file_set is None else "first"
        self.screenshots = list(screenshots or [])
        self.screenshot_by_key = dict(screenshot_by_key or {})
        self.live_activity_file = live_activity_file
        self.read_screenshot_keys: list[str] = []
        self.requested_screenshot_keys: frozenset[str] | None = None
        self.read_count = 0
        self.error: Exception | None = None
        self.fingerprint_error: Exception | None = None

    @override
    def find_publish_fingerprint(self) -> str | None:
        if self.fingerprint_error is not None:
            raise self.fingerprint_error
        return self.fingerprint

    @override
    def find_screenshots(self) -> list[PublicScreenshot]:
        return list(self.screenshots)

    @override
    def read_site_files(self, *, screenshot_keys: frozenset[str]) -> PublicSiteFileSet | None:
        self.read_count += 1
        self.requested_screenshot_keys = screenshot_keys
        if self.error is not None:
            raise self.error
        if self.file_set is None:
            return None
        return dataclasses.replace(self.file_set, screenshot_keys=screenshot_keys)

    @override
    def read_screenshot(self, key: str) -> PublicFile:
        self.read_screenshot_keys.append(key)
        if key not in self.screenshot_by_key:
            raise InvalidValueError(f"no screenshot {key}")
        return self.screenshot_by_key[key]

    @override
    def read_live_activity_file(self) -> PublicFile | None:
        return self.live_activity_file
