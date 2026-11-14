import email.utils
import logging
import math
import random
import time
import zlib
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from http import HTTPStatus
from pathlib import Path
from types import TracebackType
from typing import Final, Self, override

import httpx

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.errors import InvalidValueError, RateLimitedError, SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.http.interfaces.http_client import HttpClient, HttpResponse
from phishing_radar.http.request_policy import RequestPolicy
from phishing_radar.http.response_cache import CachedResponse, ResponseCache

DEFAULT_REQUEST_POLICY: Final = RequestPolicy()
MAX_REDIRECT_COUNT: Final = 5
_MAX_VALIDATOR_LENGTH: Final = 1024
_MAX_LENGTH_DIGIT_COUNT: Final = 20
_LOGGER: Final = logging.getLogger(__name__)
_RETURNED_STATUS_CODES: Final = frozenset({HTTPStatus.OK, HTTPStatus.NOT_FOUND})
_TRANSIENT_ERRORS: Final = (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError)
_ACCEPTED_ENCODING: Final = "gzip"
_GZIP_NAMES: Final = frozenset({"gzip", "x-gzip"})
_GZIP_WINDOW_BITS: Final = zlib.MAX_WBITS | 16
_SECURE_SCHEME: Final = "https"


class HttpxClient(HttpClient):
    """Makes polite, size-limited GET requests with httpx, following the rules in the module docstring."""

    def __init__(
        self,
        *,
        cache_folder: Path,
        clock: Clock,
        policy: RequestPolicy = DEFAULT_REQUEST_POLICY,
        sleep: Callable[[float], None] = time.sleep,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._cache = ResponseCache(cache_folder)
        self._clock = clock
        self._policy = policy
        self._sleep = sleep
        self._client = httpx.Client(
            headers={"User-Agent": policy.user_agent, "Accept-Encoding": _ACCEPTED_ENCODING},
            timeout=httpx.Timeout(policy.read_timeout_seconds, connect=policy.connect_timeout_seconds),
            follow_redirects=False,
            transport=transport,
        )

    @override
    def get(
        self, url: Url, *, max_bytes: int, headers: Mapping[str, str] | None = None, use_cache: bool = False
    ) -> HttpResponse:
        if max_bytes < 1:
            raise InvalidValueError(f"max_bytes must be positive, got {max_bytes}")
        cached_response = self._cache.load(url) if use_cache else None
        request_headers = httpx.Headers(headers)
        if cached_response is not None:
            for name, value in cached_response.conditional_headers().items():
                if name not in request_headers:
                    request_headers[name] = value
        attempt_number = 1
        while True:
            try:
                return self._get_once(url, request_headers, max_bytes, cached_response, use_cache=use_cache)
            except httpx.HTTPStatusError as error:
                wait_seconds = self._wait_after_status(url, error, attempt_number)
            except _TRANSIENT_ERRORS as error:
                wait_seconds = self._wait_after_transient_error(url, error, attempt_number)
            except (httpx.HTTPError, httpx.InvalidURL) as error:
                raise SourceUnavailableError(f"request for {url.defanged()} failed: {error}") from error
            attempt_number += 1
            _LOGGER.info(
                "Retrying %s in %.1f s (attempt %d of %d)",
                url.defanged(),
                wait_seconds,
                attempt_number,
                self._policy.max_attempt_count,
            )
            self._sleep(wait_seconds)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def _get_once(
        self,
        url: Url,
        request_headers: httpx.Headers,
        max_bytes: int,
        cached_response: CachedResponse | None,
        *,
        use_cache: bool,
    ) -> HttpResponse:
        started_at = self._clock.now()
        target = httpx.URL(str(url))
        redirect_host_names = self._policy.redirect_host_names_by_host.get(target.host, frozenset())
        for _ in range(MAX_REDIRECT_COUNT + 1):
            with self._client.stream("GET", target, headers=request_headers) as response:
                if response.has_redirect_location:
                    target = _find_redirect_target(url, target, response, redirect_host_names)
                    continue
                if response.status_code == HTTPStatus.NOT_MODIFIED:
                    return _not_modified_response(url, cached_response, max_bytes=max_bytes)
                if response.status_code not in _RETURNED_STATUS_CODES:
                    message = f"HTTP {response.status_code} from {url.defanged()}"
                    raise httpx.HTTPStatusError(message, request=response.request, response=response)
                body = self._read_body(url, response, max_bytes=max_bytes, started_at=started_at)
            content_type = response.headers.get("content-type")
            if use_cache and response.status_code == HTTPStatus.OK:
                self._update_cache(url, response.headers, body=body, content_type=content_type)
            return HttpResponse(
                url=url, status_code=response.status_code, body=body, content_type=content_type
            )
        raise SourceUnavailableError(f"{url.defanged()} redirected more than {MAX_REDIRECT_COUNT} times")

    def _read_body(
        self, url: Url, response: httpx.Response, *, max_bytes: int, started_at: datetime
    ) -> bytes:
        declared_byte_count = _declared_byte_count(response.headers)
        if declared_byte_count is not None and declared_byte_count > max_bytes:
            raise SourceUnavailableError(
                f"{url.defanged()} is {declared_byte_count} bytes, over the {max_bytes}-byte limit"
            )
        decoder = _BoundedDecoder(url, response.headers.get("content-encoding"), max_bytes=max_bytes)
        chunks: list[bytes] = []
        for raw_chunk in response.iter_raw():
            chunks.append(decoder.decode(raw_chunk))
            elapsed_seconds = (self._clock.now() - started_at).total_seconds()
            if elapsed_seconds > self._policy.max_download_seconds:
                raise SourceUnavailableError(
                    f"{url.defanged()} took longer than {self._policy.max_download_seconds:.0f} s to download"
                )
        chunks.append(decoder.finish())
        return b"".join(chunks)

    def _update_cache(
        self, url: Url, headers: httpx.Headers, *, body: bytes, content_type: str | None
    ) -> None:
        entity_tag = _validator_or_none(headers.get("etag"))
        last_modified = _validator_or_none(headers.get("last-modified"))
        if entity_tag is None and last_modified is None:
            self._cache.remove(url)
            return
        cached_response = CachedResponse(
            body=body,
            content_type=content_type,
            entity_tag=entity_tag,
            last_modified=last_modified,
            stored_at=self._clock.now(),
        )
        self._cache.save(url, cached_response)

    def _wait_after_status(self, url: Url, error: httpx.HTTPStatusError, attempt_number: int) -> float:
        status_code = error.response.status_code
        is_rate_limited = status_code == HTTPStatus.TOO_MANY_REQUESTS
        if not is_rate_limited and status_code < HTTPStatus.INTERNAL_SERVER_ERROR:
            raise SourceUnavailableError(f"HTTP {status_code} from {url.defanged()}") from error
        retry_after_seconds = self._retry_after_seconds(error.response.headers)
        if retry_after_seconds is not None and retry_after_seconds > self._policy.max_retry_after_seconds:
            raise _status_error(
                f"HTTP {status_code} from {url.defanged()} asked us to wait {retry_after_seconds:.0f} s, "
                f"more than the {self._policy.max_retry_after_seconds:.0f} s we allow",
                is_rate_limited=is_rate_limited,
                retry_after_seconds=retry_after_seconds,
            ) from error
        if attempt_number >= self._policy.max_attempt_count:
            raise _status_error(
                f"HTTP {status_code} from {url.defanged()} after {attempt_number} attempts",
                is_rate_limited=is_rate_limited,
                retry_after_seconds=retry_after_seconds,
            ) from error
        if retry_after_seconds is not None:
            return retry_after_seconds
        return self._backoff_seconds(attempt_number)

    def _wait_after_transient_error(self, url: Url, error: httpx.HTTPError, attempt_number: int) -> float:
        if attempt_number >= self._policy.max_attempt_count:
            raise SourceUnavailableError(
                f"{type(error).__name__} for {url.defanged()} after {attempt_number} attempts"
            ) from error
        return self._backoff_seconds(attempt_number)

    def _backoff_seconds(self, retry_number: int) -> float:
        jitter_ratio = random.random()  # noqa: S311
        return self._policy.retry_delay_seconds(retry_number, jitter_ratio=jitter_ratio)

    def _retry_after_seconds(self, headers: httpx.Headers) -> float | None:
        value = headers.get("retry-after")
        if value is None:
            return None
        text = value.strip()
        try:
            seconds = float(text)
        except ValueError:
            return self._seconds_until(text)
        return seconds if math.isfinite(seconds) and seconds >= 0 else None

    def _seconds_until(self, http_date: str) -> float | None:
        try:
            moment = email.utils.parsedate_to_datetime(http_date)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return max(0.0, (moment - self._clock.now()).total_seconds())


class _BoundedDecoder:
    """Undoes a gzip content encoding chunk by chunk, never producing more than ``max_bytes`` in all."""

    def __init__(self, url: Url, content_encoding: str | None, *, max_bytes: int) -> None:
        self._url = url
        self._max_bytes = max_bytes
        self._remaining_byte_count = max_bytes
        codings = [
            coding.strip().lower()
            for coding in (content_encoding or "").split(",")
            if coding.strip().lower() not in {"", "identity"}
        ]
        if len(codings) > 1 or (codings and codings[0] not in _GZIP_NAMES):
            raise SourceUnavailableError(
                f"{url.defanged()} sent an encoding we didn't ask for: {content_encoding}"
            )
        self._decompressor = zlib.decompressobj(_GZIP_WINDOW_BITS) if codings else None

    def decode(self, raw_chunk: bytes) -> bytes:
        if self._decompressor is None:
            return self._count(raw_chunk)
        try:
            output = self._decompressor.decompress(raw_chunk, self._remaining_byte_count + 1)
        except zlib.error as error:
            raise SourceUnavailableError(f"{self._url.defanged()} sent a damaged gzip body") from error
        if self._decompressor.unconsumed_tail:
            self._fail_over_limit()
        return self._count(output)

    def finish(self) -> bytes:
        if self._decompressor is None:
            return b""
        try:
            output = self._decompressor.flush()
        except zlib.error as error:
            raise SourceUnavailableError(f"{self._url.defanged()} sent a damaged gzip body") from error
        return self._count(output)

    def _count(self, output: bytes) -> bytes:
        self._remaining_byte_count -= len(output)
        if self._remaining_byte_count < 0:
            self._fail_over_limit()
        return output

    def _fail_over_limit(self) -> None:
        raise SourceUnavailableError(
            f"{self._url.defanged()} sent more than the {self._max_bytes}-byte limit"
        )


def _find_redirect_target(
    url: Url, current: httpx.URL, response: httpx.Response, redirect_host_names: frozenset[str]
) -> httpx.URL:
    try:
        target = current.join(response.headers["location"])
    except httpx.InvalidURL as error:
        raise SourceUnavailableError(f"{url.defanged()} redirected to an invalid address") from error
    if target.scheme != _SECURE_SCHEME:
        raise SourceUnavailableError(f"{url.defanged()} redirected to a plain {target.scheme} address")
    if target.host != current.host and target.host not in redirect_host_names:
        shown_host = target.host.replace(".", "[.]")
        raise SourceUnavailableError(f"{url.defanged()} redirected to a host we don't follow: {shown_host}")
    return target


def _status_error(
    message: str, *, is_rate_limited: bool, retry_after_seconds: float | None
) -> SourceUnavailableError:
    if is_rate_limited:
        return RateLimitedError(message, retry_after_seconds=retry_after_seconds)
    return SourceUnavailableError(message)


def _not_modified_response(
    url: Url, cached_response: CachedResponse | None, *, max_bytes: int
) -> HttpResponse:
    if cached_response is None:
        return HttpResponse(
            url=url,
            status_code=HTTPStatus.NOT_MODIFIED.value,
            body=b"",
            content_type=None,
            is_not_modified=True,
        )
    if len(cached_response.body) > max_bytes:
        raise SourceUnavailableError(f"cached copy of {url.defanged()} is over the {max_bytes}-byte limit")
    return HttpResponse(
        url=url,
        status_code=HTTPStatus.NOT_MODIFIED.value,
        body=cached_response.body,
        content_type=cached_response.content_type,
        is_not_modified=True,
    )


def _declared_byte_count(headers: httpx.Headers) -> int | None:
    if headers.get("content-encoding", "identity").strip().lower() != "identity":
        return None
    text = headers.get("content-length", "").strip()
    is_plain_number = text.isascii() and text.isdigit() and len(text) <= _MAX_LENGTH_DIGIT_COUNT
    return int(text) if is_plain_number else None


def _validator_or_none(value: str | None) -> str | None:
    if value is None or not value or len(value) > _MAX_VALIDATOR_LENGTH:
        return None
    return value if value.isascii() and value.isprintable() else None
