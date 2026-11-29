from datetime import UTC, datetime, timedelta, timezone

import pytest

from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.models.reported_url import ReportedUrl

SEEN_AT = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
SHA1_FINGERPRINT = "ab" * 20


def test_sighting_requires_a_utc_time() -> None:
    with pytest.raises(InvalidValueError):
        Sighting(
            domain_name=DomainName("example.test"),
            source=SightingSource.PHISHUNT,
            seen_at=datetime(2026, 12, 9, 5, 0),  # noqa: DTZ001
        )


def test_sighting_rejects_a_non_utc_offset() -> None:
    with pytest.raises(InvalidValueError):
        Sighting(
            domain_name=DomainName("example.test"),
            source=SightingSource.PHISHUNT,
            seen_at=datetime(2026, 12, 9, 5, 0, tzinfo=timezone(timedelta(hours=-5))),
        )


def test_reported_url_becomes_a_sighting_of_its_domain_name() -> None:
    url = Url.parse("https://login.examplebank-secure.test/verify")
    reported_url = ReportedUrl(url=url, source=SightingSource.OPENPHISH, seen_at=SEEN_AT)

    sighting = reported_url.to_sighting()

    assert sighting == Sighting(
        domain_name=DomainName("login.examplebank-secure.test"),
        source=SightingSource.OPENPHISH,
        seen_at=SEEN_AT,
        url=url,
    )


def test_reported_url_on_a_bare_ip_has_no_sighting() -> None:
    reported_url = ReportedUrl(
        url=Url.parse("http://192.0.2.7/login"), source=SightingSource.PHISHUNT, seen_at=SEEN_AT
    )

    assert reported_url.to_sighting() is None


def test_reported_url_never_comes_from_the_certificate_stream() -> None:
    with pytest.raises(InvalidValueError):
        ReportedUrl(
            url=Url.parse("https://example.test/"), source=SightingSource.CERTIFICATE_STREAM, seen_at=SEEN_AT
        )


def test_certificate_names_drop_wildcards_and_skip_junk() -> None:
    names = Certificate.parse_domain_names(["*.Example.test", "example.test", "192.0.2.1", "not a name", ""])

    assert names == frozenset({DomainName("example.test")})


def test_certificate_fingerprint_is_normalized() -> None:
    assert Certificate.normalize_fingerprint(" AB:CD:EF ") == "abcdef"


def test_certificate_rejects_a_malformed_fingerprint() -> None:
    with pytest.raises(InvalidValueError):
        Certificate(
            fingerprint="xyz",
            domain_names=frozenset({DomainName("example.test")}),
            issuer_name=None,
            not_before=None,
            not_after=None,
            seen_at=SEEN_AT,
        )


def test_certificate_needs_a_domain_name() -> None:
    with pytest.raises(InvalidValueError):
        Certificate(
            fingerprint=SHA1_FINGERPRINT,
            domain_names=frozenset(),
            issuer_name=None,
            not_before=None,
            not_after=None,
            seen_at=SEEN_AT,
        )


def test_certificate_gives_one_sighting_per_name_in_name_order() -> None:
    certificate = Certificate(
        fingerprint=SHA1_FINGERPRINT,
        domain_names=frozenset({DomainName("b.example.test"), DomainName("a.example.test")}),
        issuer_name="Example CA",
        not_before=SEEN_AT,
        not_after=SEEN_AT + timedelta(days=90),
        seen_at=SEEN_AT,
    )

    sightings = certificate.to_sightings()

    assert [str(sighting.domain_name) for sighting in sightings] == ["a.example.test", "b.example.test"]
    assert {sighting.source for sighting in sightings} == {SightingSource.CERTIFICATE_STREAM}


def test_certificate_with_seen_at_keeps_everything_else() -> None:
    certificate = Certificate(
        fingerprint=SHA1_FINGERPRINT,
        domain_names=frozenset({DomainName("example.test")}),
        issuer_name=None,
        not_before=None,
        not_after=None,
        seen_at=SEEN_AT,
        log_name="Example Log",
    )
    later = SEEN_AT + timedelta(hours=1)

    moved = certificate.with_seen_at(later)

    assert moved.seen_at == later
    assert moved.log_name == "Example Log"
    assert moved.domain_names == certificate.domain_names
