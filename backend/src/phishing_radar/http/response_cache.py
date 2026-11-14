import contextlib
import hashlib
import logging
import os
import secrets
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.common.models.validation import require_utc

_LOGGER: Final = logging.getLogger(__name__)
_MAX_HEADER_BYTES: Final = 16 * 1024
_TEMPORARY_SUFFIX: Final = ".partial"


@dataclass(frozen=True, slots=True, kw_only=True)
class CachedResponse:
    """A body saved from an earlier 200 response, with the validators that ask whether it changed."""

    body: bytes
    content_type: str | None
    entity_tag: str | None
    last_modified: str | None
    stored_at: datetime

    def __post_init__(self) -> None:
        require_utc(self.stored_at, field_name="stored_at")
        if self.entity_tag is None and self.last_modified is None:
            raise InvalidValueError("a cached response needs an ETag or a Last-Modified date")

    def conditional_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.entity_tag is not None:
            headers["If-None-Match"] = self.entity_tag
        if self.last_modified is not None:
            headers["If-Modified-Since"] = self.last_modified
        return headers


class _CacheFileHeader(BaseModel):
    """The first line of a cache file: which URL the body belongs to and how to revalidate it."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    format_version: Literal[1]
    url: str
    content_type: str | None
    entity_tag: str | None
    last_modified: str | None
    stored_at: datetime
    body_sha256: str


class ResponseCache:
    """Keeps one file per URL in a folder: a JSON header line, then the body."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder

    def load(self, url: Url) -> CachedResponse | None:
        path = self._path_for(url)
        try:
            with path.open("rb") as file:
                header_line = file.readline(_MAX_HEADER_BYTES)
                body = file.read()
        except FileNotFoundError:
            return None
        except OSError as error:
            _LOGGER.warning("Can't read cache file %s: %s", path.name, error)
            return None
        cached_response = _parse_cache_file(url, header_line, body)
        if cached_response is None:
            _LOGGER.warning("Ignoring damaged or mismatched cache file %s", path.name)
        return cached_response

    def save(self, url: Url, cached_response: CachedResponse) -> None:
        header = _CacheFileHeader(
            format_version=1,
            url=str(url),
            content_type=cached_response.content_type,
            entity_tag=cached_response.entity_tag,
            last_modified=cached_response.last_modified,
            stored_at=cached_response.stored_at,
            body_sha256=hashlib.sha256(cached_response.body).hexdigest(),
        )
        path = self._path_for(url)
        temporary_path = path.with_name(f"{path.name}.{secrets.token_hex(8)}{_TEMPORARY_SUFFIX}")
        try:
            self._folder.mkdir(parents=True, exist_ok=True)
            with temporary_path.open("xb") as file:
                file.write(header.model_dump_json().encode("utf-8") + b"\n")
                file.write(cached_response.body)
                file.flush()
                os.fsync(file.fileno())
            temporary_path.replace(path)
        except OSError as error:
            _LOGGER.warning("Can't write cache file %s: %s", path.name, error)
            with contextlib.suppress(OSError):
                temporary_path.unlink(missing_ok=True)

    def remove(self, url: Url) -> None:
        path = self._path_for(url)
        try:
            path.unlink(missing_ok=True)
        except OSError as error:
            _LOGGER.warning("Can't remove cache file %s: %s", path.name, error)

    def _path_for(self, url: Url) -> Path:
        return self._folder / hashlib.sha256(str(url).encode("utf-8")).hexdigest()


def _parse_cache_file(url: Url, header_line: bytes, body: bytes) -> CachedResponse | None:
    if not header_line.endswith(b"\n"):
        return None
    try:
        header = _CacheFileHeader.model_validate_json(header_line)
    except ValidationError:
        return None
    if header.url != str(url) or hashlib.sha256(body).hexdigest() != header.body_sha256:
        return None
    try:
        return CachedResponse(
            body=body,
            content_type=header.content_type,
            entity_tag=header.entity_tag,
            last_modified=header.last_modified,
            stored_at=header.stored_at,
        )
    except InvalidValueError:
        return None
