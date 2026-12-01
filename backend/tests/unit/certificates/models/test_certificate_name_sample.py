from datetime import UTC, datetime, timedelta, timezone
from typing import Final

import pytest

from phishing_radar.certificates.models.certificate_name_sample import CertificateNameSample
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError

SEEN_AT: Final = datetime(2026, 12, 10, 3, 15, 42, tzinfo=UTC)
REGISTRABLE_DOMAIN_NAME: Final = DomainName("example.com")


@pytest.mark.parametrize("name", ["example.com", "www.example.com", "mail.eu.example.com"])
def test_a_sample_keeps_a_name_within_its_registrable_domain_name(name: str) -> None:
    sample = CertificateNameSample(
        domain_name=DomainName(name), registrable_domain_name=REGISTRABLE_DOMAIN_NAME, seen_at=SEEN_AT
    )

    assert (sample.domain_name, sample.registrable_domain_name, sample.seen_at) == (
        DomainName(name),
        REGISTRABLE_DOMAIN_NAME,
        SEEN_AT,
    )


@pytest.mark.parametrize("name", ["www.example.net", "badexample.com", "com.example"])
def test_a_sample_refuses_a_name_outside_its_registrable_domain_name(name: str) -> None:
    with pytest.raises(InvalidValueError, match="not within its registrable domain name"):
        CertificateNameSample(
            domain_name=DomainName(name), registrable_domain_name=REGISTRABLE_DOMAIN_NAME, seen_at=SEEN_AT
        )


@pytest.mark.parametrize(
    "seen_at", [SEEN_AT.replace(tzinfo=None), SEEN_AT.astimezone(timezone(timedelta(hours=-5)))]
)
def test_a_sample_is_seen_at_a_utc_time(seen_at: datetime) -> None:
    with pytest.raises(InvalidValueError, match="seen_at"):
        CertificateNameSample(
            domain_name=DomainName("www.example.com"),
            registrable_domain_name=REGISTRABLE_DOMAIN_NAME,
            seen_at=seen_at,
        )
