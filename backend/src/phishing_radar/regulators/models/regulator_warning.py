import hashlib
from dataclasses import dataclass, field
from datetime import date
from enum import StrEnum
from typing import Final

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url

WARNING_ID_LENGTH: Final = 12
MAX_TITLE_LENGTH: Final = 300


class RegulatorWarningKind(StrEnum):
    """Which list a regulator's warning comes from."""

    INVESTOR_WARNING = "investor_warning"
    INVESTOR_ALERT = "investor_alert"


@dataclass(frozen=True, slots=True, kw_only=True)
class RegulatorWarning:
    """A securities regulator's public warning about a firm or website."""

    regulator: str
    kind: RegulatorWarningKind
    title: str
    published_on: date
    url: Url
    named_domain_names: frozenset[DomainName] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not self.regulator.strip():
            raise InvalidValueError("regulator must not be empty")
        if not self.title.strip() or len(self.title) > MAX_TITLE_LENGTH:
            raise InvalidValueError(f"warning title must be 1 to {MAX_TITLE_LENGTH} characters")

    @property
    def warning_id(self) -> str:
        return hashlib.sha256(str(self.url).encode("utf-8")).hexdigest()[:WARNING_ID_LENGTH]
