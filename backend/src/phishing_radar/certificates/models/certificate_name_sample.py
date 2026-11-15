from dataclasses import dataclass
from datetime import datetime

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_utc


@dataclass(frozen=True, slots=True, kw_only=True)
class CertificateNameSample:
    """A certificate name the lookalike filter did not flag, kept by the certificate watcher's sample."""

    domain_name: DomainName
    registrable_domain_name: DomainName
    seen_at: datetime

    def __post_init__(self) -> None:
        require_utc(self.seen_at, field_name="seen_at")
        if not self.domain_name.is_within(self.registrable_domain_name):
            raise InvalidValueError(
                f"{self.domain_name} is not within its registrable domain name {self.registrable_domain_name}"
            )
