import base64
import hashlib
import logging
import re
import time
from collections.abc import Callable, Mapping, Sequence
from types import TracebackType
from typing import Final, Self, override
from urllib.parse import quote
from xml.etree.ElementTree import Element

import httpx
from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.errors import ConfigurationError, SourceUnavailableError
from phishing_radar.public_site.interfaces.public_bucket import PublicBucket
from phishing_radar.public_site.models.bucket_object import BucketObject
from phishing_radar.public_site.models.public_file import PublicFile
from phishing_radar.public_site.r2_credentials import R2Credentials
from phishing_radar.public_site.s3_request_signer import (
    EMPTY_PAYLOAD_SHA256,
    S3RequestSigner,
    S3SigningKey,
    amz_date,
    canonical_query,
)

MAX_ATTEMPT_COUNT: Final = 4
FIRST_RETRY_DELAY_SECONDS: Final = 1.0
MAX_LISTING_PAGE_COUNT: Final = 100
CONNECT_TIMEOUT_SECONDS: Final = 10.0
TIMEOUT_SECONDS: Final = 60.0
_OK_STATUS_CODES: Final = frozenset({200, 204})
_TOO_MANY_REQUESTS: Final = 429
_SERVER_ERROR: Final = 500
_TRANSIENT_ERRORS: Final = (httpx.TimeoutException, httpx.NetworkError, httpx.RemoteProtocolError)
_ETAG_MD5_PATTERN: Final = re.compile(r"[0-9a-f]{32}")
_ERROR_CODE_PATTERN: Final = re.compile(r"[A-Za-z0-9]{1,64}")
_LOGGER: Final = logging.getLogger(__name__)


class R2PublicBucket(PublicBucket):
    """Lists, writes and deletes objects of one R2 bucket, path-style, signed with AWS Signature Version 4."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        credentials: R2Credentials,
        clock: Clock,
        user_agent: str,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        endpoint: str | None = None,
    ) -> None:
        self._endpoint = httpx.URL(endpoint or credentials.endpoint)
        if self._endpoint.scheme != "https" or self._endpoint.path not in {"", "/"}:
            raise ConfigurationError("the bucket's endpoint must be an https origin")
        self._bucket_name = credentials.bucket_name
        self._signer = S3RequestSigner(
            S3SigningKey(
                access_key_id=credentials.access_key_id, secret_access_key=credentials.secret_access_key
            )
        )
        self._clock = clock
        self._sleep = sleep
        self._client = httpx.Client(
            transport=transport,
            timeout=httpx.Timeout(TIMEOUT_SECONDS, connect=CONNECT_TIMEOUT_SECONDS),
            follow_redirects=False,
            headers={"User-Agent": user_agent},
        )

    @override
    def list_objects(self) -> list[BucketObject]:
        bucket_objects: list[BucketObject] = []
        continuation_token: str | None = None
        for _ in range(MAX_LISTING_PAGE_COUNT):
            query = [("list-type", "2")]
            if continuation_token is not None:
                query.append(("continuation-token", continuation_token))
            response = self._send("GET", key=None, query=query)
            page_objects, continuation_token = parse_listing(response.content)
            bucket_objects.extend(page_objects)
            if continuation_token is None:
                return bucket_objects
        raise SourceUnavailableError(f"the bucket's listing ran past {MAX_LISTING_PAGE_COUNT} pages")

    @override
    def put_object(self, public_file: PublicFile) -> None:
        content_md5 = base64.b64encode(hashlib.md5(public_file.body, usedforsecurity=False).digest()).decode()
        headers = {
            "cache-control": public_file.cache_control,
            "content-md5": content_md5,
            "content-type": public_file.content_type,
        }
        self._send("PUT", key=public_file.key, body=public_file.body, headers=headers)

    @override
    def delete_object(self, key: str) -> None:
        self._send("DELETE", key=key)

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

    def _send(
        self,
        method: str,
        *,
        key: str | None,
        query: Sequence[tuple[str, str]] = (),
        body: bytes = b"",
        headers: Mapping[str, str] | None = None,
    ) -> httpx.Response:
        path = f"/{self._bucket_name}" if key is None else f"/{self._bucket_name}/{key}"
        target = "the listing" if key is None else key
        for attempt_number in range(1, MAX_ATTEMPT_COUNT + 1):
            is_last_attempt = attempt_number == MAX_ATTEMPT_COUNT
            try:
                response = self._send_once(method, path, query, body, headers or {})
            except _TRANSIENT_ERRORS as error:
                if is_last_attempt:
                    raise SourceUnavailableError(
                        f"the public bucket didn't answer {method} {target}"
                    ) from error
                self._wait(attempt_number, f"{type(error).__name__} on {method} {target}")
                continue
            if response.status_code in _OK_STATUS_CODES:
                return response
            is_transient = response.status_code == _TOO_MANY_REQUESTS or response.status_code >= _SERVER_ERROR
            if not is_transient or is_last_attempt:
                error_code = find_error_code(response.content)
                raise SourceUnavailableError(
                    f"the public bucket answered HTTP {response.status_code} ({error_code})"
                    f" to {method} {target}"
                )
            self._wait(attempt_number, f"HTTP {response.status_code} on {method} {target}")
        raise SourceUnavailableError(f"the public bucket didn't answer {method} {target}")  # pragma: no cover

    def _send_once(
        self,
        method: str,
        path: str,
        query: Sequence[tuple[str, str]],
        body: bytes,
        headers: Mapping[str, str],
    ) -> httpx.Response:
        signed_at = self._clock.now()
        payload_sha256 = hashlib.sha256(body).hexdigest() if body else EMPTY_PAYLOAD_SHA256
        signed_headers = {
            **headers,
            "host": self._endpoint.netloc.decode("ascii"),
            "x-amz-content-sha256": payload_sha256,
            "x-amz-date": amz_date(signed_at),
        }
        authorization = self._signer.sign(
            method=method,
            path=path,
            query=query,
            headers=signed_headers,
            payload_sha256=payload_sha256,
            signed_at=signed_at,
        )
        encoded_path = quote(path, safe="/-_.~")
        query_text = canonical_query(query)
        url = f"{str(self._endpoint).rstrip('/')}{encoded_path}" + (f"?{query_text}" if query_text else "")
        request_headers = {name: value for name, value in signed_headers.items() if name != "host"}
        return self._client.request(
            method, url, content=body or None, headers={**request_headers, "authorization": authorization}
        )

    def _wait(self, attempt_number: int, reason: str) -> None:
        delay_seconds = FIRST_RETRY_DELAY_SECONDS * 2 ** (attempt_number - 1)
        _LOGGER.warning("public bucket: %s; trying again in %.0f s", reason, delay_seconds)
        self._sleep(delay_seconds)


def parse_listing(xml_bytes: bytes) -> tuple[list[BucketObject], str | None]:
    """One page of a ListObjectsV2 answer: its objects, and the token for the next page if there is one."""
    root = _parse_xml(xml_bytes)
    bucket_objects = [
        BucketObject(
            key=_child_text(contents, "Key") or "",
            md5_hex=_md5_from_etag(_child_text(contents, "ETag")),
            size_bytes=_parse_size(_child_text(contents, "Size")),
        )
        for contents in _children(root, "Contents")
    ]
    is_truncated = (_child_text(root, "IsTruncated") or "").strip().lower() == "true"
    next_token = _child_text(root, "NextContinuationToken")
    if is_truncated and not next_token:
        raise SourceUnavailableError("the bucket's listing is cut short without a continuation token")
    return bucket_objects, next_token if is_truncated else None


def find_error_code(xml_bytes: bytes) -> str:
    """The ``Code`` of an S3 error answer, such as ``AccessDenied``, or ``no error code``."""
    try:
        root = _parse_xml(xml_bytes)
    except SourceUnavailableError:
        return "no error code"
    code = (_child_text(root, "Code") or "").strip()
    return code if _ERROR_CODE_PATTERN.fullmatch(code) else "no error code"


def _parse_xml(xml_bytes: bytes) -> Element:
    try:
        return fromstring(xml_bytes)
    except (ParseError, DefusedXmlException) as error:
        raise SourceUnavailableError("the public bucket's answer isn't readable XML") from error


def _local_name(element: Element) -> str:
    return element.tag.rpartition("}")[2]


def _children(element: Element, name: str) -> list[Element]:
    return [child for child in element if _local_name(child) == name]


def _child_text(element: Element, name: str) -> str | None:
    for child in _children(element, name):
        return child.text
    return None


def _parse_size(size_text: str | None) -> int:
    text = (size_text or "").strip()
    if not text.isascii() or not text.isdigit():
        raise SourceUnavailableError("the bucket's listing names an object without a readable size")
    return int(text)


def _md5_from_etag(etag: str | None) -> str | None:
    if etag is None:
        return None
    md5_hex = etag.strip().strip('"').lower()
    return md5_hex if _ETAG_MD5_PATTERN.fullmatch(md5_hex) else None
