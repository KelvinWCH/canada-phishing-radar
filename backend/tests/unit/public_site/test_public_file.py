import hashlib

import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.public_site.models.bucket_object import BucketObject
from phishing_radar.public_site.models.public_file import PublicFile, is_public_site_key, is_screenshot_key
from phishing_radar.public_site.models.public_site_file_set import PublicSiteFileSet
from tests.examples.public_file_examples import SCREENSHOT_KEY, make_file_set, make_json_file


@pytest.mark.parametrize(
    "key",
    [
        "manifest.json",
        "candidate-details-a.json",
        "live.json",
        "screenshots/0123abcd.webp",
        "screenshots/0123abcd.png",
    ],
)
def test_is_public_site_key_accepts_contract_files_and_screenshots(key: str) -> None:
    assert is_public_site_key(key)


@pytest.mark.parametrize(
    "key",
    [
        "index.html",
        "Manifest.json",
        "a/b.json",
        "../manifest.json",
        "screenshots/x.png",
        "screenshots/x.webp",
        "screenshots/ab.jpg",
    ],
)
def test_is_public_site_key_refuses_anything_else(key: str) -> None:
    assert not is_public_site_key(key)


def test_is_screenshot_key_wants_a_hex_id() -> None:
    assert is_screenshot_key(SCREENSHOT_KEY)
    assert not is_screenshot_key("overview.json")


def test_public_file_md5_is_the_bodys() -> None:
    public_file = make_json_file("overview.json", "{}")

    assert public_file.md5_hex == hashlib.md5(b"{}", usedforsecurity=False).hexdigest()
    assert "{}" not in repr(public_file)


def test_public_file_refuses_a_bad_key_or_header() -> None:
    with pytest.raises(InvalidValueError):
        PublicFile(key="index.html", body=b"", content_type="text/html", cache_control="no-cache")
    with pytest.raises(InvalidValueError):
        PublicFile(key="overview.json", body=b"", content_type="application/json\n", cache_control="no-cache")


def test_bucket_object_wants_a_key_a_plain_md5_and_a_size() -> None:
    with pytest.raises(InvalidValueError):
        BucketObject(key="", md5_hex=None, size_bytes=0)
    with pytest.raises(InvalidValueError):
        BucketObject(key="overview.json", md5_hex="ABC", size_bytes=0)
    with pytest.raises(InvalidValueError):
        BucketObject(key="overview.json", md5_hex=None, size_bytes=-1)


def test_file_set_keys_hold_the_manifest_data_files_and_screenshots() -> None:
    file_set = make_file_set(screenshot_keys=frozenset({SCREENSHOT_KEY}))

    assert file_set.keys == frozenset({"manifest.json", "overview.json", "candidates.json", SCREENSHOT_KEY})


@pytest.mark.parametrize(
    ("manifest_key", "data_keys", "screenshot_keys"),
    [
        ("overview.json", ("candidates.json",), frozenset()),
        ("manifest.json", ("overview.json", "overview.json"), frozenset()),
        ("manifest.json", ("live.json",), frozenset()),
        ("manifest.json", ("overview.json",), frozenset({"overview.json"})),
        ("manifest.json", ("overview.json",), frozenset({"screenshots/0123abcd.png"})),
    ],
)
def test_file_set_refuses_an_inconsistent_publish(
    manifest_key: str, data_keys: tuple[str, ...], screenshot_keys: frozenset[str]
) -> None:
    with pytest.raises(InvalidValueError):
        PublicSiteFileSet(
            manifest=make_json_file(manifest_key),
            data_files=tuple(make_json_file(key) for key in data_keys),
            screenshot_keys=screenshot_keys,
        )
