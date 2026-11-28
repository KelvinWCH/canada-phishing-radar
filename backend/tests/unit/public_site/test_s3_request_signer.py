from datetime import UTC, datetime
from typing import Final

import pytest

from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.public_site.s3_request_signer import (
    EMPTY_PAYLOAD_SHA256,
    S3RequestSigner,
    S3SigningKey,
    amz_date,
    canonical_query,
)

EXAMPLE_KEY: Final = S3SigningKey(
    access_key_id="AKIAIOSFODNN7EXAMPLE",
    secret_access_key="wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",  # noqa: S106
    region="us-east-1",
)
EXAMPLE_TIME: Final = datetime(2013, 5, 24, tzinfo=UTC)
EXAMPLE_HOST: Final = "examplebucket.s3.amazonaws.com"


def _sign(method: str, path: str, query: list[tuple[str, str]], extra_headers: dict[str, str]) -> str:
    headers = {
        "host": EXAMPLE_HOST,
        "x-amz-content-sha256": EMPTY_PAYLOAD_SHA256,
        "x-amz-date": amz_date(EXAMPLE_TIME),
        **extra_headers,
    }
    return S3RequestSigner(EXAMPLE_KEY).sign(
        method=method,
        path=path,
        query=query,
        headers=headers,
        payload_sha256=EMPTY_PAYLOAD_SHA256,
        signed_at=EXAMPLE_TIME,
    )


def test_sign_matches_the_aws_get_object_example() -> None:
    authorization = _sign("GET", "/test.txt", [], {"Range": "bytes=0-9"})

    assert authorization == (
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
        "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
        "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    )


def test_sign_matches_the_aws_bucket_lifecycle_example_with_an_empty_query_value() -> None:
    authorization = _sign("GET", "/", [("lifecycle", "")], {})

    assert authorization.endswith(
        "Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
    )


def test_sign_matches_the_aws_list_objects_example_whatever_the_query_order() -> None:
    authorization = _sign("GET", "/", [("prefix", "J"), ("max-keys", "2")], {})

    assert authorization.endswith(
        "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
    )


def test_sign_changes_with_the_payload_hash() -> None:
    signer = S3RequestSigner(EXAMPLE_KEY)
    headers = {"host": EXAMPLE_HOST, "x-amz-date": amz_date(EXAMPLE_TIME)}
    signatures = {
        signer.sign(
            method="PUT",
            path="/manifest.json",
            query=[],
            headers={**headers, "x-amz-content-sha256": payload},
            payload_sha256=payload,
            signed_at=EXAMPLE_TIME,
        )
        for payload in (EMPTY_PAYLOAD_SHA256, "0" * 64)
    }

    assert len(signatures) == 2


def test_sign_refuses_a_request_without_its_host() -> None:
    with pytest.raises(ConfigurationError):
        S3RequestSigner(EXAMPLE_KEY).sign(
            method="GET",
            path="/",
            query=[],
            headers={},
            payload_sha256=EMPTY_PAYLOAD_SHA256,
            signed_at=EXAMPLE_TIME,
        )


def test_canonical_query_encodes_reserved_characters_and_sorts() -> None:
    assert canonical_query([("list-type", "2"), ("continuation-token", "1/ab==")]) == (
        "continuation-token=1%2Fab%3D%3D&list-type=2"
    )


def test_signing_key_hides_its_secret_and_refuses_spaces() -> None:
    assert "wJalr" not in repr(EXAMPLE_KEY)
    with pytest.raises(ConfigurationError):
        S3SigningKey(access_key_id="AKIA EXAMPLE", secret_access_key="secret")  # noqa: S106


def test_sign_matches_the_aws_put_object_example_and_encodes_the_path_once() -> None:
    payload_sha256 = "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
    authorization = S3RequestSigner(EXAMPLE_KEY).sign(
        method="PUT",
        path="/test$file.text",
        query=[],
        headers={
            "host": EXAMPLE_HOST,
            "date": "Fri, 24 May 2013 00:00:00 GMT",
            "x-amz-date": amz_date(EXAMPLE_TIME),
            "x-amz-storage-class": "REDUCED_REDUNDANCY",
            "x-amz-content-sha256": payload_sha256,
        },
        payload_sha256=payload_sha256,
        signed_at=EXAMPLE_TIME,
    )

    assert "SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class," in authorization
    assert authorization.endswith(
        "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
    )
