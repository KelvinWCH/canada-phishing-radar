from pathlib import Path

import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.public_site.folder_public_bucket import FolderPublicBucket
from tests.examples.public_file_examples import SCREENSHOT_KEY, make_json_file, make_screenshot


def test_put_then_list_gives_each_file_with_its_md5(tmp_path: Path) -> None:
    bucket = FolderPublicBucket(tmp_path / "public")
    overview = make_json_file("overview.json")
    screenshot = make_screenshot()

    bucket.put_object(overview)
    bucket.put_object(screenshot)

    listed = {bucket_object.key: bucket_object.md5_hex for bucket_object in bucket.list_objects()}
    assert listed == {"overview.json": overview.md5_hex, SCREENSHOT_KEY: screenshot.md5_hex}


def test_list_of_a_missing_folder_is_empty(tmp_path: Path) -> None:
    assert FolderPublicBucket(tmp_path / "absent").list_objects() == []


def test_delete_removes_a_file_and_ignores_a_missing_one(tmp_path: Path) -> None:
    bucket = FolderPublicBucket(tmp_path)
    bucket.put_object(make_json_file("overview.json"))

    bucket.delete_object("overview.json")
    bucket.delete_object("overview.json")

    assert bucket.list_objects() == []


def test_delete_refuses_a_key_outside_the_public_copy(tmp_path: Path) -> None:
    with pytest.raises(InvalidValueError):
        FolderPublicBucket(tmp_path).delete_object("../secrets/r2.env")
