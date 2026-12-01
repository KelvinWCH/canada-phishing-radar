import hashlib
import logging
from datetime import UTC, datetime
from pathlib import Path

import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.http.response_cache import CachedResponse, ResponseCache

URL = Url.parse("https://feed.example.com/feed.txt")
OTHER_URL = Url.parse("https://feed.example.com/other.txt")
STORED_AT = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)


def _cached_response(body: bytes = b"line one\nline two\n") -> CachedResponse:
    return CachedResponse(
        body=body,
        content_type="text/plain; charset=utf-8",
        entity_tag='"v1"',
        last_modified="Wed, 09 Dec 2026 04:00:00 GMT",
        stored_at=STORED_AT,
    )


def _file_name(url: Url) -> str:
    return hashlib.sha256(str(url).encode("utf-8")).hexdigest()


def test_saved_response_loads_back(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path / "cache")

    cache.save(URL, _cached_response())

    assert cache.load(URL) == _cached_response()


def test_cache_file_is_named_by_the_url_hash_and_no_partial_file_remains(tmp_path: Path) -> None:
    folder = tmp_path / "cache"

    ResponseCache(folder).save(URL, _cached_response())

    assert [path.name for path in folder.iterdir()] == [_file_name(URL)]


def test_saving_again_replaces_the_older_copy(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path)
    cache.save(URL, _cached_response(b"old"))

    cache.save(URL, _cached_response(b"new"))

    assert cache.load(URL) == _cached_response(b"new")


def test_missing_entry_loads_as_none(tmp_path: Path) -> None:
    assert ResponseCache(tmp_path / "never-created").load(URL) is None


def test_damaged_file_loads_as_none(tmp_path: Path) -> None:
    (tmp_path / _file_name(URL)).write_bytes(b"not a header\nbody")

    assert ResponseCache(tmp_path).load(URL) is None


def test_body_that_no_longer_matches_its_checksum_loads_as_none(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path)
    cache.save(URL, _cached_response())
    with (tmp_path / _file_name(URL)).open("ab") as file:
        file.write(b"tampered")

    assert cache.load(URL) is None


def test_file_written_for_another_url_loads_as_none(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path)
    cache.save(URL, _cached_response())
    (tmp_path / _file_name(URL)).rename(tmp_path / _file_name(OTHER_URL))

    assert cache.load(OTHER_URL) is None


def test_remove_forgets_the_entry(tmp_path: Path) -> None:
    cache = ResponseCache(tmp_path)
    cache.save(URL, _cached_response())

    cache.remove(URL)
    cache.remove(URL)

    assert cache.load(URL) is None


def test_save_failure_is_logged_instead_of_raised(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    not_a_folder = tmp_path / "file"
    not_a_folder.write_text("in the way", encoding="utf-8")
    cache = ResponseCache(not_a_folder)

    with caplog.at_level(logging.WARNING):
        cache.save(URL, _cached_response())

    assert cache.load(URL) is None
    assert "Can't write cache file" in caplog.text


def test_cached_response_needs_a_validator() -> None:
    with pytest.raises(InvalidValueError):
        CachedResponse(body=b"x", content_type=None, entity_tag=None, last_modified=None, stored_at=STORED_AT)


def test_conditional_headers_ask_for_the_body_only_if_it_changed() -> None:
    assert _cached_response().conditional_headers() == {
        "If-None-Match": '"v1"',
        "If-Modified-Since": "Wed, 09 Dec 2026 04:00:00 GMT",
    }
