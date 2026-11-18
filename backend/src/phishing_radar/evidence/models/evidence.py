import re
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Final, NewType

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import IpAddress, Url
from phishing_radar.common.models.validation import require_ratio, require_utc
from phishing_radar.evidence.models.default_page import DefaultPage
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.evidence.models.redirect_step import MAX_REDIRECT_STEPS, RedirectStep
from phishing_radar.evidence.models.site_builder import SiteBuilder

CaptureId = NewType("CaptureId", str)

MAX_TITLE_LENGTH: Final = 300
MAX_NAME_LENGTH: Final = 200
_CAPTURE_ID_PATTERN: Final = re.compile(r"[0-9a-f]{16}")
_SHA256_PATTERN: Final = re.compile(r"[0-9a-f]{64}")
_PERCEPTUAL_HASH_PATTERN: Final = re.compile(r"[0-9a-f]{16}")
_COUNTRY_CODE_PATTERN: Final = re.compile(r"[A-Z]{2}")
MAX_ASN: Final = 4_294_967_295
MAX_LOADED_FROM_DOMAIN_NAMES: Final = 50


def parse_capture_id(raw: str) -> CaptureId:
    """Validate text as a sandbox capture id."""
    if not _CAPTURE_ID_PATTERN.fullmatch(raw):
        raise InvalidValueError(f"capture id must be 16 lowercase hex characters: {raw!r}")
    return CaptureId(raw)


def _check_optional_text(value: str | None, *, field_name: str, max_length: int) -> None:
    if value is not None and (not value.strip() or len(value) > max_length):
        raise InvalidValueError(f"{field_name} must be 1 to {max_length} characters")


@dataclass(frozen=True, slots=True, kw_only=True)
class RegistrationRecord:
    """What RDAP says about a registrable domain name: when it was registered and by which registrar."""

    domain_name: DomainName
    registered_on: date | None
    registrar_name: str | None
    checked_at: datetime

    def __post_init__(self) -> None:
        _check_optional_text(self.registrar_name, field_name="registrar_name", max_length=MAX_NAME_LENGTH)
        require_utc(self.checked_at, field_name="checked_at")

    def age_days(self, today: date) -> int | None:
        if self.registered_on is None:
            return None
        return max(0, (today - self.registered_on).days)


@dataclass(frozen=True, slots=True, kw_only=True)
class HostingRecord:
    """Where a candidate's site is hosted: its IP address and network (ASN)."""

    candidate_id: CandidateId
    ip: IpAddress | None
    asn: int | None
    asn_name: str | None
    country_code: str | None
    checked_at: datetime

    def __post_init__(self) -> None:
        if self.asn is not None and not 0 < self.asn <= MAX_ASN:
            raise InvalidValueError(f"ASN out of range: {self.asn}")
        _check_optional_text(self.asn_name, field_name="asn_name", max_length=MAX_NAME_LENGTH)
        if self.country_code is not None and not _COUNTRY_CODE_PATTERN.fullmatch(self.country_code):
            raise InvalidValueError(f"country code must be two capital letters: {self.country_code!r}")
        require_utc(self.checked_at, field_name="checked_at")


@dataclass(frozen=True, slots=True, kw_only=True)
class VisualBrandMatch:
    """The brand a page screenshot looks most like, and how closely (0 to 1)."""

    brand_id: BrandId
    similarity_ratio: float

    def __post_init__(self) -> None:
        require_ratio(self.similarity_ratio, field_name="similarity_ratio")


@dataclass(frozen=True, slots=True, kw_only=True)
class PageRecord:
    """What a candidate's page showed, from our sandbox or from an existing urlscan.io result."""

    candidate_id: CandidateId
    captured_at: datetime
    title: str | None
    final_url: Url | None
    has_login_form: bool | None
    form_action_domain_names: frozenset[DomainName] = field(default_factory=frozenset)
    html_sha256: str | None = None
    perceptual_hash: str | None = None
    capture_id: CaptureId | None = None
    urlscan_result_url: Url | None = None
    visual_brand_match: VisualBrandMatch | None = None
    visual_default_page: DefaultPage | None = None

    def __post_init__(self) -> None:
        require_utc(self.captured_at, field_name="captured_at")
        _check_optional_text(self.title, field_name="title", max_length=MAX_TITLE_LENGTH)
        if self.html_sha256 is not None and not _SHA256_PATTERN.fullmatch(self.html_sha256):
            raise InvalidValueError("html_sha256 must be 64 lowercase hex characters")
        if self.perceptual_hash is not None and not _PERCEPTUAL_HASH_PATTERN.fullmatch(self.perceptual_hash):
            raise InvalidValueError("perceptual_hash must be 16 lowercase hex characters")
        if self.capture_id is not None:
            parse_capture_id(self.capture_id)
        if self.urlscan_result_url is not None and self.urlscan_result_url.domain_name != DomainName(
            "urlscan.io"
        ):
            raise InvalidValueError("urlscan_result_url must point at urlscan.io")


@dataclass(frozen=True, slots=True, kw_only=True)
class PageCodeRecord:
    """What our sandbox found in one captured page's code, stored beside the capture's ``PageRecord``."""

    candidate_id: CandidateId
    capture_id: CaptureId
    captured_at: datetime
    signs: frozenset[PageCodeSign] | None
    loaded_from_domain_names: frozenset[DomainName]

    def __post_init__(self) -> None:
        parse_capture_id(self.capture_id)
        require_utc(self.captured_at, field_name="captured_at")
        if len(self.loaded_from_domain_names) > MAX_LOADED_FROM_DOMAIN_NAMES:
            raise InvalidValueError(
                f"a page records at most {MAX_LOADED_FROM_DOMAIN_NAMES} domain names it loaded files from"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class PageVisitRecord:
    """How our sandbox's capture reached the page, and the site builders whose marks its code carries."""

    candidate_id: CandidateId
    capture_id: CaptureId
    captured_at: datetime
    redirect_steps: tuple[RedirectStep, ...] | None
    site_builders: frozenset[SiteBuilder] | None

    def __post_init__(self) -> None:
        parse_capture_id(self.capture_id)
        require_utc(self.captured_at, field_name="captured_at")
        if self.redirect_steps is not None and len(self.redirect_steps) > MAX_REDIRECT_STEPS:
            raise InvalidValueError(f"a page visit records at most {MAX_REDIRECT_STEPS} redirect steps")


@dataclass(frozen=True, slots=True, kw_only=True)
class Evidence:
    """Everything gathered about one candidate."""

    candidate_id: CandidateId
    registration: RegistrationRecord | None = None
    hosting: HostingRecord | None = None
    page: PageRecord | None = None
    page_code: PageCodeRecord | None = None
    certificate: Certificate | None = None
    page_visit: PageVisitRecord | None = None

    def __post_init__(self) -> None:
        for part in (self.hosting, self.page, self.page_code, self.page_visit):
            if part is not None and part.candidate_id != self.candidate_id:
                raise InvalidValueError("evidence parts must belong to the same candidate")
        for capture_part in (self.page_code, self.page_visit):
            if capture_part is not None and (
                self.page is None or self.page.captured_at != capture_part.captured_at
            ):
                raise InvalidValueError(
                    "page code and visit evidence must come from the same capture as the page"
                )
