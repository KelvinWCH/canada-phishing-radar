from abc import ABC, abstractmethod

from phishing_radar.public_site.models.public_file import PublicFile
from phishing_radar.public_site.models.public_screenshot import PublicScreenshot
from phishing_radar.public_site.models.public_site_file_set import PublicSiteFileSet


class PublicSiteFiles(ABC):
    """Reads the LAN site's files and gives their public copy, with what only the LAN may show left out."""

    @abstractmethod
    def find_publish_fingerprint(self) -> str | None: ...

    @abstractmethod
    def find_screenshots(self) -> list[PublicScreenshot]: ...

    @abstractmethod
    def read_site_files(self, *, screenshot_keys: frozenset[str]) -> PublicSiteFileSet | None: ...

    @abstractmethod
    def read_screenshot(self, key: str) -> PublicFile: ...

    @abstractmethod
    def read_live_activity_file(self) -> PublicFile | None: ...
