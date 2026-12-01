import contextlib
from datetime import UTC, datetime

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.certificates.certificate_der_reader import CertificateDerReader
from phishing_radar.common.models.errors import InvalidValueError
from tests.examples.certificate_der_examples import (
    COMMON_NAME_OID,
    ORGANIZATION_OID,
    distinguished_name,
    encode,
    to_be_signed,
    whole_certificate,
)


def test_read_to_be_signed_gives_common_name_then_dns_names_issuer_and_validity() -> None:
    details = CertificateDerReader().read_to_be_signed(to_be_signed())

    assert details.raw_names == ["www.example.test", "www.example.test", "example.test"]
    assert details.issuer_name == "Example CA"
    assert details.not_before == datetime(2026, 12, 1, tzinfo=UTC)
    assert details.not_after == datetime(2027, 3, 1, tzinfo=UTC)


def test_read_certificate_reads_the_to_be_signed_part_of_a_whole_certificate() -> None:
    details = CertificateDerReader().read_certificate(whole_certificate(to_be_signed(common_name=None)))

    assert details.raw_names == ["www.example.test", "example.test"]


def test_read_uses_the_issuer_common_name_when_it_has_no_organization() -> None:
    issuer = distinguished_name((COMMON_NAME_OID, "Example Issuing CA 1"))

    details = CertificateDerReader().read_to_be_signed(to_be_signed(issuer=issuer))

    assert details.issuer_name == "Example Issuing CA 1"


def test_read_prefers_the_issuer_organization_over_its_common_name() -> None:
    issuer = distinguished_name((COMMON_NAME_OID, "R1"), (ORGANIZATION_OID, "Example Trust"))

    assert (
        CertificateDerReader().read_to_be_signed(to_be_signed(issuer=issuer)).issuer_name == "Example Trust"
    )


def test_read_accepts_a_certificate_without_a_version_field_or_names() -> None:
    details = CertificateDerReader().read_to_be_signed(
        to_be_signed(has_version=False, common_name=None, dns_names=())
    )

    assert details.raw_names == []


@pytest.mark.parametrize(
    ("raw_time", "expected"),
    [
        (b"491231235959Z", datetime(2049, 12, 31, 23, 59, 59, tzinfo=UTC)),
        (b"500101000000Z", datetime(1950, 1, 1, tzinfo=UTC)),
    ],
)
def test_read_puts_two_digit_years_from_50_in_the_1900s(raw_time: bytes, expected: datetime) -> None:
    details = CertificateDerReader().read_to_be_signed(to_be_signed(not_before=encode(0x17, raw_time)))

    assert details.not_before == expected


def test_read_leaves_an_unreadable_time_out() -> None:
    details = CertificateDerReader().read_to_be_signed(to_be_signed(not_before=encode(0x17, b"not a time")))

    assert details.not_before is None


@pytest.mark.parametrize("raw_time", [b"00010101000000+0100", b"99991231235959-0100"])
def test_read_leaves_out_a_time_that_falls_off_the_calendar_in_utc(raw_time: bytes) -> None:
    details = CertificateDerReader().read_to_be_signed(to_be_signed(not_before=encode(0x18, raw_time)))

    assert details.not_before is None


def test_read_rejects_a_truncated_certificate() -> None:
    with pytest.raises(InvalidValueError):
        CertificateDerReader().read_to_be_signed(to_be_signed()[:-10])


def test_read_rejects_a_certificate_that_is_not_a_sequence() -> None:
    with pytest.raises(InvalidValueError):
        CertificateDerReader().read_certificate(encode(0x04, b"\x00"))


@given(st.binary(max_size=300))
def test_read_raises_only_invalid_value_error_on_arbitrary_bytes(raw: bytes) -> None:
    reader = CertificateDerReader()
    for read in (reader.read_certificate, reader.read_to_be_signed):
        with contextlib.suppress(InvalidValueError):
            read(raw)


@given(st.integers(min_value=0, max_value=len(to_be_signed()) - 1))
def test_read_rejects_every_truncation_of_a_valid_certificate(length: int) -> None:
    with pytest.raises(InvalidValueError):
        CertificateDerReader().read_to_be_signed(to_be_signed()[:length])
