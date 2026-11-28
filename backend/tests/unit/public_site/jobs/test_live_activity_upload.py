import pytest

from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.public_site.jobs.live_activity_upload import LiveActivityUpload
from tests.examples.public_file_examples import make_json_file
from tests.fakes.fake_public_site_files import FakePublicSiteFiles
from tests.fakes.in_memory_public_bucket import InMemoryPublicBucket


def test_upload_if_changed_uploads_the_first_time_and_then_only_changes() -> None:
    files = FakePublicSiteFiles(live_activity_file=make_json_file("live.json", '{"n":1}'))
    bucket = InMemoryPublicBucket()
    upload = LiveActivityUpload(files=files, bucket=bucket)

    first = upload.upload_if_changed()
    unchanged = upload.upload_if_changed()
    files.live_activity_file = make_json_file("live.json", '{"n":2}')
    changed = upload.upload_if_changed()

    assert (first, unchanged, changed) == (True, False, True)
    assert bucket.put_keys == ["live.json", "live.json"]


def test_upload_if_changed_uploads_nothing_without_a_live_activity_file() -> None:
    bucket = InMemoryPublicBucket()

    assert not LiveActivityUpload(files=FakePublicSiteFiles(), bucket=bucket).upload_if_changed()
    assert bucket.put_keys == []


def test_upload_if_changed_tries_again_after_a_failed_upload() -> None:
    files = FakePublicSiteFiles(live_activity_file=make_json_file("live.json"))
    bucket = InMemoryPublicBucket()
    bucket.failing_keys.add("live.json")
    upload = LiveActivityUpload(files=files, bucket=bucket)
    with pytest.raises(SourceUnavailableError):
        upload.upload_if_changed()
    bucket.failing_keys.clear()

    assert upload.upload_if_changed()
