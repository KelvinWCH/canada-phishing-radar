from collections.abc import Iterable

from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.domain_name import DomainName


class NewestCertificateFinder:
    """The newest certificate (by when we saw it) among the stream's and the candidate's own evidence."""

    def __init__(self, certificates: Iterable[Certificate]) -> None:
        self._newest_by_domain_name: dict[DomainName, Certificate] = {}
        for certificate in certificates:
            for domain_name in certificate.domain_names:
                current = self._newest_by_domain_name.get(domain_name)
                if current is None or _newness(certificate) > _newness(current):
                    self._newest_by_domain_name[domain_name] = certificate

    def find_newest(
        self, domain_name: DomainName, evidence_certificate: Certificate | None
    ) -> Certificate | None:
        found = [
            certificate
            for certificate in (self._newest_by_domain_name.get(domain_name), evidence_certificate)
            if certificate is not None
        ]
        return max(found, key=_newness, default=None)


def _newness(certificate: Certificate) -> tuple[float, str]:
    return certificate.seen_at.timestamp(), certificate.fingerprint
