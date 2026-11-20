import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from phishing_radar.candidates.models.candidate import CandidateId, parse_candidate_id
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.common.models.validation import require_utc
from phishing_radar.evidence.display_text import clean_display_text
from phishing_radar.evidence.models.evidence import (
    MAX_LOADED_FROM_DOMAIN_NAMES,
    MAX_TITLE_LENGTH,
    CaptureId,
    parse_capture_id,
)
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.evidence.models.redirect_step import (
    MAX_REDIRECT_STEPS,
    REDIRECT_STATUSES,
    RedirectMethod,
    RedirectStep,
)
from phishing_radar.evidence.models.site_builder import SiteBuilder
from phishing_radar.evidence.utc_timestamp import parse_utc_timestamp

RESULT_SCHEMA_VERSION: Final = 3
PAGE_CODE_SCHEMA_VERSION: Final = 2
PAGE_VISIT_SCHEMA_VERSION: Final = 3
READABLE_SCHEMA_VERSIONS: Final = frozenset({1, 2, 3})
SCREENSHOT_FILE_NAME: Final = "screenshot.png"
MAX_FORM_ACTION_COUNT: Final = 50
MAX_PAGE_CODE_SIGN_COUNT: Final = 32
MAX_SITE_BUILDER_COUNT: Final = 32
MAX_HOST_LENGTH: Final = 253
_PAGE_CODE_FIELD_NAMES: Final = frozenset({"page_code_signs", "loaded_from_domain_names"})
_PAGE_VISIT_FIELD_NAMES: Final = frozenset({"site_builders", "redirect_steps"})
MAX_ERROR_LENGTH: Final = 1000
_SHA256_PATTERN: Final = re.compile(r"[0-9a-f]{64}")
_PERCEPTUAL_HASH_PATTERN: Final = re.compile(r"[0-9a-f]{16}")


class CaptureStatus(StrEnum):
    """How a sandbox capture ended."""

    OK = "ok"
    TIMEOUT = "timeout"
    ERROR = "error"
    BLOCKED = "blocked"


PAGE_STATUSES: Final = frozenset({CaptureStatus.OK, CaptureStatus.TIMEOUT})


class _RedirectStepFile(BaseModel):
    """One redirect step as ``result.json`` holds it."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    host: Annotated[str, Field(min_length=1, max_length=MAX_HOST_LENGTH)]
    method: RedirectMethod
    status: int | None


class _CaptureResultFile(BaseModel):
    """``result.json`` as schema versions 1, 2 and 3 define it."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    schema_version: int
    capture_id: str
    candidate_id: str
    status: CaptureStatus
    error: Annotated[str, Field(max_length=MAX_ERROR_LENGTH)] | None
    requested_url: str
    final_url: str | None
    title: str | None
    has_login_form: bool | None
    form_action_domain_names: Annotated[tuple[str, ...], Field(max_length=MAX_FORM_ACTION_COUNT)]
    page_code_signs: Annotated[tuple[str, ...], Field(max_length=MAX_PAGE_CODE_SIGN_COUNT)] | None = None
    loaded_from_domain_names: (
        Annotated[tuple[str, ...], Field(max_length=MAX_LOADED_FROM_DOMAIN_NAMES)] | None
    ) = None
    site_builders: Annotated[tuple[str, ...], Field(max_length=MAX_SITE_BUILDER_COUNT)] | None = None
    redirect_steps: Annotated[tuple[_RedirectStepFile, ...], Field(max_length=MAX_REDIRECT_STEPS)] | None = (
        None
    )
    html_sha256: str | None
    perceptual_hash: str | None
    screenshot_file: Literal["screenshot.png"] | None
    started_at: str
    finished_at: str


@dataclass(frozen=True, slots=True, kw_only=True)
class CaptureResult:
    """One finished sandbox capture, with every field checked."""

    capture_id: CaptureId
    candidate_id: CandidateId
    status: CaptureStatus
    requested_url: Url
    final_url: Url | None
    title: str | None
    has_login_form: bool | None
    form_action_domain_names: frozenset[DomainName]
    page_code_signs: frozenset[PageCodeSign] | None
    loaded_from_domain_names: frozenset[DomainName] | None
    html_sha256: str | None
    perceptual_hash: str | None
    has_screenshot: bool
    started_at: datetime
    finished_at: datetime
    has_page_visit: bool = False
    redirect_steps: tuple[RedirectStep, ...] | None = None
    site_builders: frozenset[SiteBuilder] | None = None

    def __post_init__(self) -> None:
        parse_capture_id(self.capture_id)
        parse_candidate_id(self.candidate_id)
        if self.title is not None and (not self.title.strip() or len(self.title) > MAX_TITLE_LENGTH):
            raise InvalidValueError(f"title must be 1 to {MAX_TITLE_LENGTH} characters")
        if self.html_sha256 is not None and not _SHA256_PATTERN.fullmatch(self.html_sha256):
            raise InvalidValueError("html_sha256 must be 64 lowercase hex characters")
        if self.perceptual_hash is not None and not _PERCEPTUAL_HASH_PATTERN.fullmatch(self.perceptual_hash):
            raise InvalidValueError("perceptual_hash must be 16 lowercase hex characters")
        require_utc(self.started_at, field_name="started_at")
        require_utc(self.finished_at, field_name="finished_at")
        if self.finished_at < self.started_at:
            raise InvalidValueError("a capture can't finish before it starts")
        if self.loaded_from_domain_names is None and self.page_code_signs is not None:
            raise InvalidValueError("page code signs come only with the domain names the page loaded from")
        if not self.has_page_visit and (self.redirect_steps is not None or self.site_builders is not None):
            raise InvalidValueError("redirect steps and site builders come only with a page visit")
        if self.redirect_steps is not None and len(self.redirect_steps) > MAX_REDIRECT_STEPS:
            raise InvalidValueError(f"a capture records at most {MAX_REDIRECT_STEPS} redirect steps")

    @property
    def has_page_code(self) -> bool:
        return self.loaded_from_domain_names is not None

    @classmethod
    def parse_json(cls, raw: bytes) -> Self:
        try:
            result_file = _CaptureResultFile.model_validate_json(raw)
        except ValidationError as error:
            error_types = sorted({detail["type"] for detail in error.errors()})
            raise InvalidValueError(
                f"result.json doesn't match schema 1, 2 or 3 ({', '.join(error_types)})"
            ) from error
        if result_file.schema_version not in READABLE_SCHEMA_VERSIONS:
            raise InvalidValueError("result.json has an unknown schema version")
        has_page_code_fields = result_file.model_fields_set >= _PAGE_CODE_FIELD_NAMES
        if has_page_code_fields != (result_file.schema_version >= PAGE_CODE_SCHEMA_VERSION):
            raise InvalidValueError("result.json's page code fields don't match its schema version")
        if result_file.loaded_from_domain_names is None and has_page_code_fields:
            raise InvalidValueError("result.json field 'loaded_from_domain_names' is invalid")
        has_page_visit_fields = result_file.model_fields_set >= _PAGE_VISIT_FIELD_NAMES
        if has_page_visit_fields != (result_file.schema_version >= PAGE_VISIT_SCHEMA_VERSION):
            raise InvalidValueError("result.json's page visit fields don't match its schema version")
        return cls(
            capture_id=_parse_field("capture_id", parse_capture_id, result_file.capture_id),
            candidate_id=_parse_field("candidate_id", parse_candidate_id, result_file.candidate_id),
            status=result_file.status,
            requested_url=_parse_field("requested_url", Url.parse, result_file.requested_url),
            final_url=_parse_optional_field("final_url", Url.parse, result_file.final_url),
            title=clean_display_text(result_file.title, max_length=MAX_TITLE_LENGTH),
            has_login_form=result_file.has_login_form,
            form_action_domain_names=_parse_domain_names(result_file.form_action_domain_names),
            page_code_signs=_parse_signs(result_file.page_code_signs),
            loaded_from_domain_names=(
                None
                if result_file.loaded_from_domain_names is None
                else _parse_domain_names(result_file.loaded_from_domain_names)
            ),
            html_sha256=result_file.html_sha256,
            perceptual_hash=result_file.perceptual_hash,
            has_screenshot=result_file.screenshot_file == SCREENSHOT_FILE_NAME,
            started_at=_parse_field("started_at", parse_utc_timestamp, result_file.started_at),
            finished_at=_parse_field("finished_at", parse_utc_timestamp, result_file.finished_at),
            has_page_visit=has_page_visit_fields,
            redirect_steps=_parse_redirect_steps(result_file.redirect_steps),
            site_builders=_parse_site_builders(result_file.site_builders),
        )


def _parse_field[T](field_name: str, parse: Callable[[str], T], raw: str) -> T:
    try:
        return parse(raw)
    except InvalidValueError as error:
        raise InvalidValueError(f"result.json field {field_name!r} is invalid") from error


def _parse_optional_field[T](field_name: str, parse: Callable[[str], T], raw: str | None) -> T | None:
    return None if raw is None else _parse_field(field_name, parse, raw)


def _parse_signs(raw_signs: tuple[str, ...] | None) -> frozenset[PageCodeSign] | None:
    if raw_signs is None:
        return None
    known_values = {sign.value for sign in PageCodeSign}
    return frozenset(PageCodeSign(raw_sign) for raw_sign in raw_signs if raw_sign in known_values)


def _parse_site_builders(raw_builders: tuple[str, ...] | None) -> frozenset[SiteBuilder] | None:
    if raw_builders is None:
        return None
    known_values = {builder.value for builder in SiteBuilder}
    return frozenset(SiteBuilder(raw_builder) for raw_builder in raw_builders if raw_builder in known_values)


def _parse_redirect_steps(raw_steps: tuple[_RedirectStepFile, ...] | None) -> tuple[RedirectStep, ...] | None:
    if raw_steps is None:
        return None
    steps: list[RedirectStep] = []
    for raw_step in raw_steps:
        is_http = raw_step.method is RedirectMethod.HTTP
        if (raw_step.status in REDIRECT_STATUSES) != is_http or (not is_http and raw_step.status is not None):
            raise InvalidValueError("result.json field 'redirect_steps' is invalid")
        try:
            domain_name = DomainName.parse(raw_step.host)
        except InvalidValueError:
            continue
        steps.append(
            RedirectStep(domain_name=domain_name, method=raw_step.method, http_status=raw_step.status)
        )
    return tuple(steps)


def _parse_domain_names(raw_names: tuple[str, ...]) -> frozenset[DomainName]:
    domain_names: set[DomainName] = set()
    for raw_name in raw_names:
        try:
            domain_names.add(DomainName.parse(raw_name))
        except InvalidValueError:
            continue
    return frozenset(domain_names)
