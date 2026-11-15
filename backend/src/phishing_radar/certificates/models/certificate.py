import re
from dataclasses import dataclass
from datetime import datetime
from typing import Final, Self

from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_utc

_FINGERPRINT_PATTERN: Final = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
WILDCARD_PREFIX: Final = "*."
MAX_ISSUER_LENGTH: Final = 200


@dataclass(frozen=True, slots=True, kw_only=True)
class Certificate:
    """A TLS certificate from a Certificate Transparency log."""

    fingerprint: str
    domain_names: frozenset[DomainName]
    issuer_name: str | None
    not_before: datetime | None
    not_after: datetime | None
    seen_at: datetime
    log_name: str | None = None

    def __post_init__(self) -> None:
        if not _FINGERPRINT_PATTERN.fullmatch(self.fingerprint):
            raise InvalidValueError(f"certificate fingerprint must be lowercase hex: {self.fingerprint!r}")
        if not self.domain_names:
            raise InvalidValueError("a certificate needs at least one domain name")
        if self.issuer_name is not None and len(self.issuer_name) > MAX_ISSUER_LENGTH:
            raise InvalidValueError("issuer name is too long")
        require_utc(self.seen_at, field_name="seen_at")
        for name, moment in (("not_before", self.not_before), ("not_after", self.not_after)):
            if moment is not None:
                require_utc(moment, field_name=name)

    @staticmethod
    def normalize_fingerprint(raw: str) -> str:
        return raw.strip().replace(":", "").lower()

    @classmethod
    def parse_domain_names(cls, raw_names: list[str]) -> frozenset[DomainName]:
        domain_names: set[DomainName] = set()
        for raw_name in raw_names:
            text = raw_name.strip()
            text = text.removeprefix(WILDCARD_PREFIX)
            try:
                domain_names.add(DomainName.parse(text))
            except InvalidValueError:
                continue
        return frozenset(domain_names)

    def to_sightings(self) -> list[Sighting]:
        return [
            Sighting(domain_name=domain_name, source=SightingSource.CERTIFICATE_STREAM, seen_at=self.seen_at)
            for domain_name in sorted(self.domain_names, key=str)
        ]

    def with_seen_at(self, seen_at: datetime) -> Self:
        return type(self)(
            fingerprint=self.fingerprint,
            domain_names=self.domain_names,
            issuer_name=self.issuer_name,
            not_before=self.not_before,
            not_after=self.not_after,
            seen_at=seen_at,
            log_name=self.log_name,
        )
