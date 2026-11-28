import base64
import hashlib
from collections.abc import Callable
from typing import Final

import httpx
import pytest

from phishing_radar.common.models.errors import ConfigurationError, SourceUnavailableError
from phishing_radar.public_site.models.bucket_object import BucketObject
from phishing_radar.public_site.r2_credentials import R2Credentials
from phishing_radar.public_site.r2_public_bucket import R2PublicBucket, find_error_code, parse_listing
from tests.examples.public_file_examples import make_json_file
from tests.fakes.fake_clock import FakeClock

ACCOUNT_ID: Final = "0123456789abcdef0123456789abcdef"
SECRET_ACCESS_KEY: Final = "b2" * 32
CREDENTIALS: Final = R2Credentials(
    account_id=ACCOUNT_ID,
    access_key_id="fedcba9876543210fedcba9876543210",
    secret_access_key=SECRET_ACCESS_KEY,
    bucket_name="radar-data",
)
HOST: Final = f"{ACCOUNT_ID}.r2.cloudflarestorage.com"
NAMESPACE: Final = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'


def _bucket(
    handler: Callable[[httpx.Request], httpx.Response], sleeps: list[float] | None = None
) -> R2PublicBucket:
    return R2PublicBucket(
        credentials=CREDENTIALS,
        clock=FakeClock(),
        user_agent="PhishingRadar/test",
        transport=httpx.MockTransport(handler),
        sleep=(sleeps if sleeps is not None else []).append,
    )


def _listing(keys_and_etags: list[tuple[str, str]], *, next_token: str | None = None) -> bytes:
    contents = "".join(
        f"<Contents><Key>{key}</Key><ETag>{etag}</ETag><Size>{len(key)}</Size></Contents>"
        for key, etag in keys_and_etags
    )
    truncation = (
        f"<IsTruncated>true</IsTruncated><NextContinuationToken>{next_token}</NextContinuationToken>"
        if next_token
        else "<IsTruncated>false</IsTruncated>"
    )
    body = f"<Name>radar-data</Name>{contents}{truncation}"
    return f"<ListBucketResult {NAMESPACE}>{body}</ListBucketResult>".encode()


def test_put_object_sends_a_signed_request_with_the_files_headers() -> None:
    requests: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200)

    public_file = make_json_file("manifest.json", '{"m":1}')
    with _bucket(answer) as bucket:
        bucket.put_object(public_file)

    request = requests[0]
    assert request.method == "PUT"
    assert str(request.url) == f"https://{HOST}/radar-data/manifest.json"
    assert request.content == b'{"m":1}'
    assert request.headers["content-type"] == "application/json; charset=utf-8"
    assert request.headers["cache-control"] == "public, max-age=60"
    assert (
        request.headers["content-md5"]
        == base64.b64encode(hashlib.md5(b'{"m":1}', usedforsecurity=False).digest()).decode()
    )
    assert request.headers["x-amz-content-sha256"] == hashlib.sha256(b'{"m":1}').hexdigest()
    assert request.headers["x-amz-date"] == "20261209T050000Z"
    assert request.headers["user-agent"] == "PhishingRadar/test"
    authorization = request.headers["authorization"]
    assert authorization.startswith(
        "AWS4-HMAC-SHA256 Credential=fedcba9876543210fedcba9876543210/20261209/auto/s3/aws4_request, "
        "SignedHeaders=cache-control;content-md5;content-type;host;x-amz-content-sha256;x-amz-date, "
        "Signature="
    )
    assert SECRET_ACCESS_KEY not in str(request.headers)


def test_list_objects_follows_continuation_tokens_and_reads_md5_etags() -> None:
    queries: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        queries.append(request.url.query.decode())
        if "continuation-token" not in request.url.query.decode():
            return httpx.Response(
                200,
                content=_listing([("a.json", '"' + "a" * 32 + '"')], next_token="t/1=="),  # noqa: S106
            )
        return httpx.Response(200, content=_listing([("b.json", '"' + "b" * 32 + '-2"')]))

    objects = _bucket(answer).list_objects()

    assert objects == [
        BucketObject(key="a.json", md5_hex="a" * 32, size_bytes=6),
        BucketObject(key="b.json", md5_hex=None, size_bytes=6),
    ]
    assert queries == ["list-type=2", "continuation-token=t%2F1%3D%3D&list-type=2"]


def test_delete_object_accepts_no_content() -> None:
    methods: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        methods.append(f"{request.method} {request.url.path}")
        return httpx.Response(204)

    _bucket(answer).delete_object("screenshots/0123abcd.png")

    assert methods == ["DELETE /radar-data/screenshots/0123abcd.png"]


def test_put_object_tries_again_after_server_errors_and_rate_limits() -> None:
    statuses = iter([503, 429, 200])
    sleeps: list[float] = []

    _bucket(lambda request: httpx.Response(next(statuses)), sleeps).put_object(
        make_json_file("overview.json")
    )

    assert sleeps == [1.0, 2.0]


def test_put_object_tries_again_after_a_network_error() -> None:
    attempts: list[int] = []

    def answer(request: httpx.Request) -> httpx.Response:
        attempts.append(1)
        if len(attempts) == 1:
            raise httpx.ConnectError("connection reset", request=request)
        return httpx.Response(200)

    _bucket(answer).put_object(make_json_file("overview.json"))

    assert len(attempts) == 2


def test_put_object_gives_up_after_four_attempts() -> None:
    sleeps: list[float] = []

    with pytest.raises(SourceUnavailableError, match="HTTP 500"):
        _bucket(lambda request: httpx.Response(500), sleeps).put_object(make_json_file("overview.json"))

    assert sleeps == [1.0, 2.0, 4.0]


def test_a_refusal_raises_at_once_with_the_error_code() -> None:
    body = b"<Error><Code>SignatureDoesNotMatch</Code><Message>The request signature...</Message></Error>"
    sleeps: list[float] = []

    with pytest.raises(
        SourceUnavailableError, match=r"HTTP 403 \(SignatureDoesNotMatch\) to PUT overview\.json"
    ):
        _bucket(lambda request: httpx.Response(403, content=body), sleeps).put_object(
            make_json_file("overview.json")
        )

    assert sleeps == []


def test_a_redirect_is_never_followed() -> None:
    with pytest.raises(SourceUnavailableError, match="HTTP 307"):
        _bucket(
            lambda request: httpx.Response(307, headers={"location": "https://elsewhere.example/"})
        ).delete_object("overview.json")


def test_parse_listing_reads_answers_without_a_namespace() -> None:
    xml = (
        b"<ListBucketResult><Contents><Key>x.json</Key><ETag>&quot;"
        + b"c" * 32
        + b"&quot;</ETag><Size>1234</Size></Contents>"
    )
    xml += b"<IsTruncated>false</IsTruncated></ListBucketResult>"

    assert parse_listing(xml) == ([BucketObject(key="x.json", md5_hex="c" * 32, size_bytes=1234)], None)


@pytest.mark.parametrize("size_element", ["", "<Size></Size>", "<Size>-1</Size>", "<Size>12.5</Size>"])
def test_parse_listing_refuses_an_object_without_a_readable_size(size_element: str) -> None:
    xml = f"<ListBucketResult><Contents><Key>x.json</Key>{size_element}</Contents></ListBucketResult>"

    with pytest.raises(SourceUnavailableError, match="size"):
        parse_listing(xml.encode())


def test_parse_listing_refuses_a_truncated_page_without_a_token() -> None:
    with pytest.raises(SourceUnavailableError, match="continuation token"):
        parse_listing(b"<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>")


def test_parse_listing_refuses_xml_with_entities() -> None:
    xml = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY e "x">]><ListBucketResult>&e;</ListBucketResult>'

    with pytest.raises(SourceUnavailableError, match="readable XML"):
        parse_listing(xml)


def test_find_error_code_keeps_only_a_plain_code() -> None:
    assert find_error_code(b"<Error><Code>AccessDenied</Code></Error>") == "AccessDenied"
    assert find_error_code(b"<Error><Code>Access Denied <script></Code></Error>") == "no error code"
    assert find_error_code(b"not xml") == "no error code"


def test_bucket_refuses_an_endpoint_that_is_not_an_https_origin() -> None:
    with pytest.raises(ConfigurationError):
        R2PublicBucket(
            credentials=CREDENTIALS,
            clock=FakeClock(),
            user_agent="PhishingRadar/test",
            endpoint="http://127.0.0.1",
        )
