import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Final, override

from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.job_run import JobOutcome
from phishing_radar.public_site.interfaces.public_bucket import PublicBucket
from phishing_radar.public_site.interfaces.public_site_files import PublicSiteFiles
from phishing_radar.public_site.models.bucket_object import BucketObject
from phishing_radar.public_site.models.public_bucket_limit import PublicBucketLimit
from phishing_radar.public_site.models.public_file import (
    LIVE_ACTIVITY_KEY,
    PublicFile,
    is_public_site_key,
    is_screenshot_key,
)
from phishing_radar.public_site.models.public_screenshot import PublicScreenshot, sort_newest_first
from phishing_radar.public_site.models.public_site_file_set import PublicSiteFileSet

JOB_NAME: Final = "upload-public-site"
NOTHING_PUBLISHED_MESSAGE: Final = "nothing published yet"
BYTES_PER_GB: Final = 1_000_000_000
_LOGGER: Final = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True, kw_only=True)
class _ScreenshotChoice:
    """The screenshots an upload keeps, with their sizes, and what it did with the rest."""

    size_by_key: dict[str, int]
    uploaded_count: int
    pruned_count: int


class UploadPublicSiteJob(Job):
    """Uploads the public copy of the latest publish to the public bucket, within ``limit``."""

    def __init__(self, *, files: PublicSiteFiles, bucket: PublicBucket, limit: PublicBucketLimit) -> None:
        self._files = files
        self._bucket = bucket
        self._limit = limit

    @property
    @override
    def name(self) -> str:
        return JOB_NAME

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        if self._files.find_publish_fingerprint() is None:
            return JobOutcome(item_count=0, message=NOTHING_PUBLISHED_MESSAGE)
        object_by_key = {bucket_object.key: bucket_object for bucket_object in self._bucket.list_objects()}
        choice = self._keep_newest_screenshots(object_by_key)
        file_set = self._files.read_site_files(screenshot_keys=frozenset(choice.size_by_key))
        if file_set is None:
            return JobOutcome(item_count=0, message=NOTHING_PUBLISHED_MESSAGE)
        uploaded_count = choice.uploaded_count + self._upload_changed_data_files(file_set, object_by_key)
        stale_keys = find_stale_keys(file_set, object_by_key.keys())
        for key in stale_keys:
            self._bucket.delete_object(key)
        unchanged_count = max(len(file_set.keys) - uploaded_count, 0)
        held_bytes = _count_held_bytes(file_set, object_by_key, choice.size_by_key)
        pruned_text = f", {choice.pruned_count} screenshots pruned" if choice.pruned_count else ""
        return JobOutcome(
            item_count=uploaded_count,
            message=(
                f"{uploaded_count} uploaded, {unchanged_count} unchanged, {len(stale_keys)} deleted"
                f"{pruned_text}; bucket holds {held_bytes / BYTES_PER_GB:.2f} GB"
                f" of {self._limit.max_bytes / BYTES_PER_GB:g} GB"
            ),
        )

    def _keep_newest_screenshots(self, object_by_key: Mapping[str, BucketObject]) -> _ScreenshotChoice:
        reserved_bytes = sum(
            bucket_object.size_bytes
            for bucket_object in object_by_key.values()
            if not is_screenshot_key(bucket_object.key)
        )
        max_screenshot_bytes = self._limit.max_bytes - reserved_bytes
        screenshots = sort_newest_first(self._files.find_screenshots())
        size_by_key: dict[str, int] = {}
        held_bytes = uploaded_count = skipped_count = 0
        for screenshot in screenshots:
            if len(size_by_key) >= self._limit.max_screenshot_count:
                break
            bucket_object = object_by_key.get(screenshot.key)
            public_file = None if bucket_object is not None else self._read_screenshot(screenshot)
            if bucket_object is None and public_file is None:
                skipped_count += 1
                continue
            size_bytes = bucket_object.size_bytes if bucket_object is not None else _body_size(public_file)
            if held_bytes + size_bytes > max_screenshot_bytes:
                break
            if public_file is not None:
                self._bucket.put_object(public_file)
                uploaded_count += 1
            size_by_key[screenshot.key] = size_bytes
            held_bytes += size_bytes
        return _ScreenshotChoice(
            size_by_key=size_by_key,
            uploaded_count=uploaded_count,
            pruned_count=len(screenshots) - len(size_by_key) - skipped_count,
        )

    def _read_screenshot(self, screenshot: PublicScreenshot) -> PublicFile | None:
        try:
            return self._files.read_screenshot(screenshot.key)
        except InvalidValueError as error:
            _LOGGER.warning("Skipped screenshot %s: %s", screenshot.key, error)
            return None

    def _upload_changed_data_files(
        self, file_set: PublicSiteFileSet, object_by_key: Mapping[str, BucketObject]
    ) -> int:
        uploaded_count = 0
        for public_file in (*file_set.data_files, file_set.manifest):
            bucket_object = object_by_key.get(public_file.key)
            if bucket_object is None or bucket_object.md5_hex != public_file.md5_hex:
                self._bucket.put_object(public_file)
                uploaded_count += 1
        return uploaded_count


def find_stale_keys(file_set: PublicSiteFileSet, bucket_keys: Iterable[str]) -> list[str]:
    """The public site files in the bucket that ``file_set`` no longer lists, apart from ``live.json``."""
    listed_keys = file_set.keys
    return sorted(
        key
        for key in bucket_keys
        if is_public_site_key(key) and key != LIVE_ACTIVITY_KEY and key not in listed_keys
    )


def _count_held_bytes(
    file_set: PublicSiteFileSet, object_by_key: Mapping[str, BucketObject], size_by_key: Mapping[str, int]
) -> int:
    left_alone_bytes = sum(
        bucket_object.size_bytes
        for key, bucket_object in object_by_key.items()
        if not is_public_site_key(key) or key == LIVE_ACTIVITY_KEY
    )
    file_bytes = sum(len(public_file.body) for public_file in (*file_set.data_files, file_set.manifest))
    screenshot_bytes = sum(size_by_key.get(key, 0) for key in file_set.screenshot_keys)
    return left_alone_bytes + file_bytes + screenshot_bytes


def _body_size(public_file: PublicFile | None) -> int:
    return 0 if public_file is None else len(public_file.body)
