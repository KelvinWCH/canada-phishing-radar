import hashlib
from collections import Counter
from datetime import UTC, date, datetime
from typing import Final

from phishing_radar.certificates.models.certificate_name_sample import CertificateNameSample
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder

SAMPLE_ONE_IN: Final = 100
MAX_SAMPLES_PER_REGISTRABLE_DOMAIN_PER_DAY: Final = 5


class CertificateNameSampler:
    """Picks the certificate names to keep: always the same ones, at most a few per registrable domain a day.

    A name is picked when the SHA-256 of its text, read as a number, is a multiple of ``SAMPLE_ONE_IN``, so
    every run over the same names picks the same ones. A few big hosts issue a large share of all
    certificates, so only the first ``MAX_SAMPLES_PER_REGISTRABLE_DOMAIN_PER_DAY`` picked names of each
    registrable domain name are kept each UTC day. A name seen again that day, such as a certificate after
    its precertificate, is kept again and counts again: remembering every kept name would cost memory, and
    training keeps one example per registrable domain name anyway.

    The counts cover one UTC day and are cleared when a picked name from another day arrives, so they never
    hold more than one day of samples. Names that straddle midnight can clear them more than once, which only
    lets a few extra names through.
    """

    def __init__(self, registrable_name_finder: RegistrableDomainNameFinder) -> None:
        self._registrable_name_finder = registrable_name_finder
        self._counted_day: date | None = None
        self._sample_count_by_registrable_domain_name: Counter[DomainName] = Counter()

    def sample(self, domain_name: DomainName, *, seen_at: datetime) -> CertificateNameSample | None:
        if not _is_picked(domain_name):
            return None
        day = seen_at.astimezone(UTC).date()
        if day != self._counted_day:
            self._counted_day = day
            self._sample_count_by_registrable_domain_name.clear()
        registrable_domain_name = self._registrable_name_finder.find_registrable_domain_name(domain_name)
        if registrable_domain_name is None:
            return None
        if (
            self._sample_count_by_registrable_domain_name[registrable_domain_name]
            >= MAX_SAMPLES_PER_REGISTRABLE_DOMAIN_PER_DAY
        ):
            return None
        self._sample_count_by_registrable_domain_name[registrable_domain_name] += 1
        return CertificateNameSample(
            domain_name=domain_name, registrable_domain_name=registrable_domain_name, seen_at=seen_at
        )


def _is_picked(domain_name: DomainName) -> bool:
    return int(hashlib.sha256(domain_name.value.encode()).hexdigest(), 16) % SAMPLE_ONE_IN == 0
