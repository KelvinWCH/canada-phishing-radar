from dataclasses import dataclass

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.public_site.models.public_file import (
    LIVE_ACTIVITY_KEY,
    MANIFEST_KEY,
    PublicFile,
    is_screenshot_key,
)
from phishing_radar.public_site.models.public_screenshot import is_public_screenshot_key


@dataclass(frozen=True, slots=True, kw_only=True)
class PublicSiteFileSet:
    """The public copy of one publish, without ``live.json``, which the certificate watcher writes apart."""

    manifest: PublicFile
    data_files: tuple[PublicFile, ...]
    screenshot_keys: frozenset[str]

    def __post_init__(self) -> None:
        if self.manifest.key != MANIFEST_KEY:
            raise InvalidValueError(f"the manifest's key must be {MANIFEST_KEY}")
        keys = [data_file.key for data_file in self.data_files]
        if len(set(keys)) != len(keys):
            raise InvalidValueError("each data file may appear only once")
        if {MANIFEST_KEY, LIVE_ACTIVITY_KEY} & set(keys):
            raise InvalidValueError("the data files hold neither the manifest nor live.json")
        if any(is_screenshot_key(key) for key in keys):
            raise InvalidValueError("screenshots are listed by key, not as data files")
        if not all(is_public_screenshot_key(key) for key in self.screenshot_keys):
            raise InvalidValueError("every screenshot key must be screenshots/<hex id>.webp")

    @property
    def keys(self) -> frozenset[str]:
        return frozenset({self.manifest.key, *(data_file.key for data_file in self.data_files)}) | (
            self.screenshot_keys
        )
