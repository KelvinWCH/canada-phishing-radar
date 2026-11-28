from datetime import UTC, datetime
from typing import Final

import pytest

from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.common.models.job_run import JobOutcome
from phishing_radar.public_site.jobs.upload_public_site_job import (
    NOTHING_PUBLISHED_MESSAGE,
    UploadPublicSiteJob,
    find_stale_keys,
)
from phishing_radar.public_site.models.public_bucket_limit import PublicBucketLimit
from phishing_radar.public_site.models.public_screenshot import PublicScreenshot
from tests.examples.public_file_examples import (
    FIRST_CAPTURED_AT,
    OTHER_SCREENSHOT_KEY,
    SCREENSHOT_KEY,
    make_file_set,
    make_hourly_screenshots,
    make_json_file,
    make_screenshot,
    make_screenshot_key,
)
from tests.fakes.fake_public_site_files import FakePublicSiteFiles
from tests.fakes.in_memory_public_bucket import InMemoryPublicBucket

SCREENSHOT_BYTES: Final = 1_000
DATA_BYTES: Final = 21


def _job(
    files: FakePublicSiteFiles, bucket: InMemoryPublicBucket, limit: PublicBucketLimit | None = None
) -> UploadPublicSiteJob:
    return UploadPublicSiteJob(files=files, bucket=bucket, limit=limit or PublicBucketLimit())


def _files_with_hourly_screenshots(count: int) -> FakePublicSiteFiles:
    screenshots = make_hourly_screenshots(count)
    return FakePublicSiteFiles(
        make_file_set(),
        screenshots=screenshots,
        screenshot_by_key={
            screenshot.key: make_screenshot(screenshot.key, size_bytes=SCREENSHOT_BYTES)
            for screenshot in screenshots
        },
    )


def _message(outcome: JobOutcome) -> str:
    assert outcome.message is not None
    return outcome.message


def _captured_first(key: str = SCREENSHOT_KEY) -> PublicScreenshot:
    return PublicScreenshot(key=key, captured_at=FIRST_CAPTURED_AT)


def _screenshot_keys(*indexes: int) -> frozenset[str]:
    return frozenset(make_screenshot_key(index) for index in indexes)


def test_run_uploads_every_file_into_an_empty_bucket_with_the_manifest_last() -> None:
    files = FakePublicSiteFiles(
        make_file_set(),
        screenshots=[_captured_first()],
        screenshot_by_key={SCREENSHOT_KEY: make_screenshot()},
    )
    bucket = InMemoryPublicBucket()

    outcome = _job(files, bucket).run(last_success_at=None)

    assert bucket.put_keys == [SCREENSHOT_KEY, "overview.json", "candidates.json", "manifest.json"]
    assert files.requested_screenshot_keys == frozenset({SCREENSHOT_KEY})
    assert outcome.item_count == 4
    assert outcome.message == "4 uploaded, 0 unchanged, 0 deleted; bucket holds 0.00 GB of 9 GB"


def test_run_uploads_only_files_whose_bytes_changed() -> None:
    bucket = InMemoryPublicBucket()
    _job(FakePublicSiteFiles(make_file_set()), bucket).run(last_success_at=None)
    bucket.put_keys.clear()

    outcome = _job(FakePublicSiteFiles(make_file_set(overview_text='{"o":2}')), bucket).run(
        last_success_at=None
    )

    assert bucket.put_keys == ["overview.json"]
    assert _message(outcome).startswith("1 uploaded, 2 unchanged, 0 deleted;")


def test_run_reads_only_screenshots_the_bucket_lacks() -> None:
    files = FakePublicSiteFiles(
        make_file_set(),
        screenshots=[_captured_first(), _captured_first(OTHER_SCREENSHOT_KEY)],
        screenshot_by_key={OTHER_SCREENSHOT_KEY: make_screenshot(OTHER_SCREENSHOT_KEY)},
    )
    bucket = InMemoryPublicBucket()
    bucket.put_object(make_screenshot())
    bucket.put_keys.clear()

    _job(files, bucket).run(last_success_at=None)

    assert files.read_screenshot_keys == [OTHER_SCREENSHOT_KEY]
    assert files.requested_screenshot_keys == frozenset({SCREENSHOT_KEY, OTHER_SCREENSHOT_KEY})


def test_run_deletes_stale_public_files_after_the_manifest() -> None:
    bucket = InMemoryPublicBucket()
    for public_file in (
        make_json_file("candidate-details.json"),
        make_screenshot(),
        make_json_file("live.json"),
    ):
        bucket.put_object(public_file)
    bucket.foreign_md5_by_key["robots.txt"] = None

    outcome = _job(FakePublicSiteFiles(make_file_set()), bucket).run(last_success_at=None)

    assert bucket.deleted_keys == ["candidate-details.json", SCREENSHOT_KEY]
    assert "live.json" in bucket.file_by_key
    assert "robots.txt" in bucket.foreign_md5_by_key
    assert _message(outcome).startswith("3 uploaded, 0 unchanged, 2 deleted;")


def test_run_deletes_png_screenshots_an_older_upload_left() -> None:
    bucket = InMemoryPublicBucket()
    bucket.foreign_md5_by_key["screenshots/0123456789abcdef.png"] = None

    _job(FakePublicSiteFiles(make_file_set()), bucket).run(last_success_at=None)

    assert bucket.deleted_keys == ["screenshots/0123456789abcdef.png"]


def test_run_writes_again_an_object_whose_md5_the_bucket_did_not_report() -> None:
    bucket = InMemoryPublicBucket()
    bucket.foreign_md5_by_key["overview.json"] = None

    _job(FakePublicSiteFiles(make_file_set()), bucket).run(last_success_at=None)

    assert "overview.json" in bucket.put_keys


def test_run_with_nothing_published_touches_nothing() -> None:
    bucket = InMemoryPublicBucket()
    bucket.put_object(make_json_file("overview.json"))

    outcome = _job(FakePublicSiteFiles(None), bucket).run(last_success_at=None)

    assert outcome.message == NOTHING_PUBLISHED_MESSAGE
    assert bucket.list_count == 0
    assert bucket.deleted_keys == []


def test_run_stops_before_the_manifest_when_a_data_file_fails() -> None:
    bucket = InMemoryPublicBucket()
    bucket.failing_keys.add("candidates.json")

    with pytest.raises(SourceUnavailableError):
        _job(FakePublicSiteFiles(make_file_set()), bucket).run(last_success_at=None)

    assert "manifest.json" not in bucket.file_by_key
    assert bucket.deleted_keys == []


def test_run_keeps_every_screenshot_that_fits_the_limit() -> None:
    files = _files_with_hourly_screenshots(3)

    outcome = _job(files, InMemoryPublicBucket(), PublicBucketLimit(max_bytes=3 * SCREENSHOT_BYTES)).run(
        last_success_at=None
    )

    assert files.requested_screenshot_keys == _screenshot_keys(0, 1, 2)
    assert "pruned" not in _message(outcome)


def test_run_prunes_the_oldest_screenshots_to_stay_under_the_byte_limit() -> None:
    files = _files_with_hourly_screenshots(5)
    bucket = InMemoryPublicBucket()
    limit = PublicBucketLimit(max_bytes=3 * SCREENSHOT_BYTES + DATA_BYTES)

    outcome = _job(files, bucket, limit).run(last_success_at=None)

    assert files.requested_screenshot_keys == _screenshot_keys(2, 3, 4)
    assert files.read_screenshot_keys == [make_screenshot_key(index) for index in (4, 3, 2, 1)]
    assert {key for key in bucket.file_by_key if key.startswith("screenshots/")} == _screenshot_keys(2, 3, 4)
    assert bucket.count_held_bytes() <= limit.max_bytes
    assert _message(outcome).startswith("6 uploaded, 0 unchanged, 0 deleted, 2 screenshots pruned;")


def test_run_counts_everything_else_the_bucket_holds_against_the_limit() -> None:
    files = _files_with_hourly_screenshots(3)
    bucket = InMemoryPublicBucket()
    bucket.foreign_md5_by_key["backup.tar"] = None
    bucket.foreign_size_by_key["backup.tar"] = 2 * SCREENSHOT_BYTES

    _job(files, bucket, PublicBucketLimit(max_bytes=3 * SCREENSHOT_BYTES)).run(last_success_at=None)

    assert files.requested_screenshot_keys == _screenshot_keys(2)
    assert "backup.tar" in bucket.foreign_md5_by_key


def test_run_deletes_screenshots_already_in_the_bucket_once_they_are_pruned() -> None:
    bucket = InMemoryPublicBucket()
    _job(_files_with_hourly_screenshots(2), bucket).run(last_success_at=None)
    bucket.put_keys.clear()
    limit = PublicBucketLimit(max_bytes=2 * SCREENSHOT_BYTES + DATA_BYTES)

    outcome = _job(_files_with_hourly_screenshots(3), bucket, limit).run(last_success_at=None)

    assert bucket.put_keys == [make_screenshot_key(2)]
    assert bucket.deleted_keys == [make_screenshot_key(0)]
    assert _message(outcome).startswith("1 uploaded, 4 unchanged, 1 deleted, 1 screenshots pruned;")


def test_run_prunes_the_oldest_screenshots_past_the_screenshot_count() -> None:
    files = _files_with_hourly_screenshots(4)

    _job(files, InMemoryPublicBucket(), PublicBucketLimit(max_screenshot_count=2)).run(last_success_at=None)

    assert files.requested_screenshot_keys == _screenshot_keys(2, 3)
    assert files.read_screenshot_keys == [make_screenshot_key(3), make_screenshot_key(2)]


def test_run_keeps_screenshots_without_a_capture_time_last() -> None:
    untimed = PublicScreenshot(key=make_screenshot_key(9), captured_at=None)
    files = _files_with_hourly_screenshots(2)
    files.screenshots.insert(0, untimed)
    files.screenshot_by_key[untimed.key] = make_screenshot(untimed.key, size_bytes=SCREENSHOT_BYTES)

    _job(files, InMemoryPublicBucket(), PublicBucketLimit(max_screenshot_count=2)).run(last_success_at=None)

    assert files.requested_screenshot_keys == _screenshot_keys(0, 1)


def test_run_skips_a_screenshot_it_cannot_read_and_keeps_the_rest() -> None:
    files = _files_with_hourly_screenshots(3)
    del files.screenshot_by_key[make_screenshot_key(1)]

    outcome = _job(files, InMemoryPublicBucket()).run(last_success_at=None)

    assert files.requested_screenshot_keys == _screenshot_keys(0, 2)
    assert "pruned" not in _message(outcome)


def test_run_reports_what_the_bucket_holds_against_the_limit() -> None:
    bucket = InMemoryPublicBucket()
    bucket.put_object(make_json_file("live.json"))
    bucket.foreign_md5_by_key["backup.tar"] = None
    bucket.foreign_size_by_key["backup.tar"] = 1_230_000_000

    outcome = _job(_files_with_hourly_screenshots(2), bucket).run(last_success_at=None)

    assert _message(outcome).endswith("; bucket holds 1.23 GB of 9 GB")


def test_find_stale_keys_leaves_live_activity_and_foreign_keys_alone() -> None:
    file_set = make_file_set()

    stale_keys = find_stale_keys(
        file_set,
        ["overview.json", "live.json", "old.json", "index.html", "screenshots/ab.webp", "a/b.json"],
    )

    assert stale_keys == ["old.json", "screenshots/ab.webp"]


def test_job_name_is_upload_public_site() -> None:
    job = _job(FakePublicSiteFiles(None), InMemoryPublicBucket())

    assert job.name == "upload-public-site"
    assert job.run(last_success_at=datetime(2026, 12, 1, tzinfo=UTC)).item_count == 0
