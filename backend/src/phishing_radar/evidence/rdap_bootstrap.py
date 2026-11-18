import re
from collections.abc import Mapping
from typing import Final, Self

from pydantic import BaseModel, ConfigDict, ValidationError

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url

IANA_RDAP_BOOTSTRAP_URL: Final = "https://data.iana.org/rdap/dns.json"
SECURE_SCHEME: Final = "https"
_ENTRY_PATTERN: Final = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*")
_MIN_SERVICE_PARTS: Final = 2


class _BootstrapFile(BaseModel):
    """The parts of RFC 9224's bootstrap JSON we read: ``services`` is a list of ``[entries, urls]`` pairs."""

    model_config = ConfigDict(frozen=True, strict=True, extra="ignore")

    services: tuple[tuple[tuple[str, ...], ...], ...]


class RdapBootstrap:
    """Maps top-level domains (and any longer suffixes the file lists) to RDAP base URLs."""

    def __init__(self, base_url_by_suffix: Mapping[str, Url]) -> None:
        self._base_url_by_suffix = dict(base_url_by_suffix)

    @classmethod
    def parse(cls, raw: bytes) -> Self:
        try:
            bootstrap_file = _BootstrapFile.model_validate_json(raw)
        except ValidationError as error:
            raise InvalidValueError("RDAP bootstrap file is malformed") from error
        base_url_by_suffix: dict[str, Url] = {}
        for service in bootstrap_file.services:
            if len(service) < _MIN_SERVICE_PARTS:
                continue
            entries, base_url_texts = service[0], service[1]
            base_url = _choose_base_url(base_url_texts)
            if base_url is None:
                continue
            for entry in entries:
                suffix = entry.strip().lower().rstrip(".")
                if _ENTRY_PATTERN.fullmatch(suffix):
                    base_url_by_suffix.setdefault(suffix, base_url)
        if not base_url_by_suffix:
            raise InvalidValueError("RDAP bootstrap file lists no usable servers")
        return cls(base_url_by_suffix)

    def find_base_url(self, domain_name: DomainName) -> Url | None:
        labels = domain_name.labels
        for start in range(1, len(labels)):
            base_url = self._base_url_by_suffix.get(".".join(labels[start:]))
            if base_url is not None:
                return base_url
        return None


def _choose_base_url(base_url_texts: tuple[str, ...]) -> Url | None:
    for text in base_url_texts:
        try:
            base_url = Url.parse(text if text.endswith("/") else f"{text}/")
        except InvalidValueError:
            continue
        if base_url.scheme == SECURE_SCHEME and not base_url.query:
            return base_url
    return None
