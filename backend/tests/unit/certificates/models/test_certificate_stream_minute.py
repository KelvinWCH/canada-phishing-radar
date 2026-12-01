from datetime import UTC, datetime, timedelta, timezone

import pytest

from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.common.models.errors import InvalidValueError

MINUTE_START = datetime(2026, 12, 9, 13, 15, tzinfo=UTC)


def test_a_minute_keeps_its_counts() -> None:
    minute = CertificateStreamMinute(
        minute_start=MINUTE_START, certificate_count=14_000, candidate_certificate_count=3
    )

    assert minute.certificate_count == 14_000
    assert minute.candidate_certificate_count == 3


@pytest.mark.parametrize(
    "minute_start",
    [
        MINUTE_START.replace(tzinfo=None),
        MINUTE_START.astimezone(timezone(timedelta(hours=-5))),
        MINUTE_START + timedelta(seconds=30),
        MINUTE_START + timedelta(microseconds=1),
    ],
)
def test_a_minute_starts_on_a_whole_utc_minute(minute_start: datetime) -> None:
    with pytest.raises(InvalidValueError):
        CertificateStreamMinute(minute_start=minute_start, certificate_count=1, candidate_certificate_count=0)


@pytest.mark.parametrize(("certificate_count", "candidate_certificate_count"), [(-1, 0), (5, -1), (5, 6)])
def test_counts_are_never_negative_and_candidates_never_outnumber_certificates(
    certificate_count: int, candidate_certificate_count: int
) -> None:
    with pytest.raises(InvalidValueError):
        CertificateStreamMinute(
            minute_start=MINUTE_START,
            certificate_count=certificate_count,
            candidate_certificate_count=candidate_certificate_count,
        )
