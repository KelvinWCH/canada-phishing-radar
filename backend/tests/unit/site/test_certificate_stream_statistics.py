from datetime import timedelta

from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.site.certificate_stream_statistics import CertificateStreamStatistics
from tests.examples.site_snapshot_examples import NOW, STREAM_MINUTES, TODAY


def minute(minutes_ago: int, certificate_count: int) -> CertificateStreamMinute:
    return CertificateStreamMinute(
        minute_start=NOW - timedelta(minutes=minutes_ago),
        certificate_count=certificate_count,
        candidate_certificate_count=0,
    )


def statistics(
    *minutes: CertificateStreamMinute, certificates: tuple[Certificate, ...] = ()
) -> CertificateStreamStatistics:
    return CertificateStreamStatistics(stream_minutes=minutes, certificates=certificates, generated_at=NOW)


def test_the_example_stream_is_connected_at_1100_certificates_a_minute() -> None:
    stream = statistics(*STREAM_MINUTES)

    assert stream.is_connected()
    assert stream.find_certificates_per_minute() == 1100.0
    assert stream.find_last_certificate_at() == NOW
    assert stream.count_since(NOW - timedelta(days=1)) == 11_530
    assert stream.count_on(TODAY) == 11_030
    assert stream.count_on(TODAY - timedelta(days=1)) == 500


def test_records_for_the_same_minute_are_added_together() -> None:
    stream = statistics(minute(3, 100), minute(3, 50))

    assert stream.find_certificates_per_minute() == 150.0
    assert stream.count_on(TODAY) == 150


def test_a_stream_saved_7_minutes_ago_is_still_connected() -> None:
    stream = statistics(minute(7, 900))

    assert stream.is_connected()


def test_a_stream_quiet_for_over_10_minutes_is_not_connected() -> None:
    stream = statistics(minute(11, 900), minute(12, 0))

    assert not stream.is_connected()
    assert stream.find_last_certificate_at() == NOW - timedelta(minutes=10)


def test_the_rate_counts_empty_minutes_in_the_last_10() -> None:
    stream = statistics(minute(6, 900), minute(7, 0))

    assert stream.find_certificates_per_minute() == 450.0


def test_minutes_with_nothing_give_no_rate_and_no_last_certificate() -> None:
    stream = statistics(minute(0, 0), minute(30, 5))

    assert not stream.is_connected()
    assert stream.find_certificates_per_minute() is None
    assert stream.find_last_certificate_at() == NOW - timedelta(minutes=29)
    assert statistics().find_last_certificate_at() is None


def test_a_stored_certificate_can_be_newer_than_the_minute_counts() -> None:
    certificate = Certificate(
        fingerprint="e" * 40,
        domain_names=frozenset({DomainName("login.example.test")}),
        issuer_name=None,
        not_before=None,
        not_after=None,
        seen_at=NOW - timedelta(seconds=20),
    )

    stream = statistics(minute(40, 10), certificates=(certificate,))

    assert stream.find_last_certificate_at() == NOW - timedelta(seconds=20)
