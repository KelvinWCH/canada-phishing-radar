import hashlib
from datetime import UTC, datetime

import pytest

from phishing_radar.certificates.static_ct_certificate_log import (
    ENTRIES_PER_TILE,
    StaticCtCertificateLog,
    tile_path,
)
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError, SourceUnavailableError
from phishing_radar.common.models.url import Url
from tests.examples.certificate_der_examples import (
    ORGANIZATION_OID,
    distinguished_name,
    tile_leaf,
    to_be_signed,
    whole_certificate,
)
from tests.fakes.fake_http_client import FakeHttpClient

LOG_URL = "https://ct.example.test/examplelog2027h1/"
FIRST_LOGGED_AT_MILLISECONDS = 1_796_000_000_000


def _log(http_client: FakeHttpClient) -> StaticCtCertificateLog:
    return StaticCtCertificateLog(
        log_url=Url.parse(LOG_URL), log_name="Example Log 2027h1", http_client=http_client
    )


def _tile(*, entry_count: int = ENTRIES_PER_TILE) -> bytes:
    leaves = []
    for index in range(entry_count):
        names = (f"site{index}.example.test",)
        if index % 2:
            certificate_der = whole_certificate(to_be_signed(common_name=None, dns_names=names))
            leaves.append(
                tile_leaf(
                    logged_at_milliseconds=FIRST_LOGGED_AT_MILLISECONDS + index,
                    certificate_der=certificate_der,
                )
            )
        else:
            leaves.append(
                tile_leaf(
                    logged_at_milliseconds=FIRST_LOGGED_AT_MILLISECONDS + index,
                    certificate_der=to_be_signed(common_name=None, dns_names=names),
                    is_precertificate=True,
                )
            )
    return b"".join(leaves)


@pytest.mark.parametrize(
    ("tile_index", "expected"),
    [
        (0, "000"),
        (999, "999"),
        (1000, "x001/000"),
        (1_234_067, "x001/x234/067"),
        (5_259_085, "x005/x259/085"),
    ],
)
def test_tile_path_writes_groups_of_three_digits_with_x_before_all_but_the_last(
    tile_index: int, expected: str
) -> None:
    assert tile_path(tile_index) == expected


def test_tile_path_rejects_a_negative_index() -> None:
    with pytest.raises(InvalidValueError):
        tile_path(-1)


def test_find_full_tile_count_divides_the_checkpoint_tree_size_by_256() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(
        LOG_URL + "checkpoint", b"ct.example.test/examplelog2027h1\n1000\nroot=\n\n- sig\n"
    )

    assert _log(http_client).find_full_tile_count() == 3


def test_find_full_tile_count_rejects_a_checkpoint_without_a_tree_size() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(LOG_URL + "checkpoint", b"origin only\n")

    with pytest.raises(SourceUnavailableError):
        _log(http_client).find_full_tile_count()


def test_read_tile_turns_certificate_and_precertificate_entries_into_certificates() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(LOG_URL + "tile/data/x001/234", _tile())

    tile = _log(http_client).read_tile(1234)

    assert tile.tile_index == 1234
    assert tile.entry_count == ENTRIES_PER_TILE
    assert len(tile.certificates) == ENTRIES_PER_TILE
    assert tile.first_logged_at == datetime.fromtimestamp(FIRST_LOGGED_AT_MILLISECONDS / 1000, tz=UTC)
    precertificate, certificate = tile.certificates[0], tile.certificates[1]
    assert precertificate.domain_names == {DomainName.parse("site0.example.test")}
    assert certificate.domain_names == {DomainName.parse("site1.example.test")}
    assert certificate.seen_at == datetime.fromtimestamp((FIRST_LOGGED_AT_MILLISECONDS + 1) / 1000, tz=UTC)
    assert certificate.issuer_name == "Example CA"
    assert certificate.log_name == "Example Log 2027h1"
    certificate_der = whole_certificate(to_be_signed(common_name=None, dns_names=("site1.example.test",)))
    assert certificate.fingerprint == hashlib.sha256(certificate_der).hexdigest()


def test_read_tile_leaves_out_entries_without_a_domain_name() -> None:
    nameless = tile_leaf(
        logged_at_milliseconds=FIRST_LOGGED_AT_MILLISECONDS,
        certificate_der=whole_certificate(to_be_signed(common_name=None, dns_names=("192.0.2.1",))),
    )
    http_client = FakeHttpClient()
    http_client.add_response(LOG_URL + "tile/data/000", nameless + _tile(entry_count=ENTRIES_PER_TILE - 1))

    tile = _log(http_client).read_tile(0)

    assert tile.entry_count == ENTRIES_PER_TILE
    assert len(tile.certificates) == ENTRIES_PER_TILE - 1


@pytest.mark.parametrize("logged_at_milliseconds", [2**63, 253_402_300_800_000])
def test_read_tile_rejects_an_entry_logged_after_the_year_9999(logged_at_milliseconds: int) -> None:
    late_entry = tile_leaf(
        logged_at_milliseconds=logged_at_milliseconds,
        certificate_der=whole_certificate(to_be_signed(common_name=None)),
    )
    http_client = FakeHttpClient()
    http_client.add_response(LOG_URL + "tile/data/000", late_entry + _tile(entry_count=ENTRIES_PER_TILE - 1))

    with pytest.raises(InvalidValueError, match="out of range"):
        _log(http_client).read_tile(0)


def test_read_tile_cleans_hidden_and_bidirectional_characters_from_the_issuer_name() -> None:
    issuer = distinguished_name(
        (ORGANIZATION_OID, "Example\N{RIGHT-TO-LEFT OVERRIDE}Trust\N{ZERO WIDTH SPACE}CA")
    )
    spoofed = tile_leaf(
        logged_at_milliseconds=FIRST_LOGGED_AT_MILLISECONDS,
        certificate_der=whole_certificate(to_be_signed(issuer=issuer)),
    )
    http_client = FakeHttpClient()
    http_client.add_response(LOG_URL + "tile/data/000", spoofed + _tile(entry_count=ENTRIES_PER_TILE - 1))

    tile = _log(http_client).read_tile(0)

    assert tile.certificates[0].issuer_name == "Example Trust CA"


def test_read_tile_rejects_a_partial_tile() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(LOG_URL + "tile/data/000", _tile(entry_count=10))

    with pytest.raises(InvalidValueError):
        _log(http_client).read_tile(0)


def test_read_tile_rejects_extra_bytes_after_the_last_entry() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(LOG_URL + "tile/data/000", _tile() + b"\x00")

    with pytest.raises(InvalidValueError):
        _log(http_client).read_tile(0)


def test_read_tile_raises_source_unavailable_when_the_log_answers_404() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(LOG_URL + "tile/data/000", b"", status_code=404)

    with pytest.raises(SourceUnavailableError):
        _log(http_client).read_tile(0)
