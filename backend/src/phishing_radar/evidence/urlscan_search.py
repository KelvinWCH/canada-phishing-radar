import ipaddress
import re
import uuid
from collections.abc import Mapping
from datetime import datetime
from http import HTTPStatus
from types import MappingProxyType
from typing import Final, override
from urllib.parse import urlencode

from pydantic import BaseModel, ConfigDict, ValidationError

from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.display_text import clean_display_text
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError, RateLimitedError, SourceUnavailableError
from phishing_radar.common.models.url import IpAddress, Url
from phishing_radar.evidence.interfaces.page_scan_search import PageScanSearch
from phishing_radar.evidence.models.evidence import (
    MAX_ASN,
    MAX_NAME_LENGTH,
    MAX_TITLE_LENGTH,
    Evidence,
    HostingRecord,
    PageRecord,
)
from phishing_radar.evidence.request_budget import RequestBudget
from phishing_radar.evidence.utc_timestamp import parse_utc_timestamp
from phishing_radar.http.interfaces.http_client import HttpClient, HttpResponse

URLSCAN_SEARCH_URL: Final = "https://urlscan.io/api/v1/search/"
URLSCAN_RESULT_PAGE_URL_PREFIX: Final = "https://urlscan.io/result/"
DEFAULT_MAX_SEARCHES_PER_HOUR: Final = 20
SECONDS_PER_HOUR: Final = 3600.0
RATE_LIMIT_PAUSE_SECONDS: Final = 3600.0
MAX_RESPONSE_BYTES: Final = 512_000
SEARCH_HEADERS: Final[Mapping[str, str]] = MappingProxyType({"Accept": "application/json"})
_ASN_PATTERN: Final = re.compile(r"AS(\d{1,10})", re.IGNORECASE)
_COUNTRY_CODE_PATTERN: Final = re.compile(r"[A-Z]{2}")


class _UrlscanModel(BaseModel):
    """Settings for every urlscan.io response model: strict, immutable, and ignoring fields we don't read."""

    model_config = ConfigDict(frozen=True, strict=True, extra="ignore")


class _UrlscanTask(_UrlscanModel):
    """What was submitted: the scan id, when it ran and the submitted URL's domain name."""

    uuid: str
    time: str
    domain: str | None = None


class _UrlscanPage(_UrlscanModel):
    """What the scanned page ended up as, after any redirects."""

    url: str | None = None
    domain: str | None = None
    title: str | None = None
    ip: str | None = None
    asn: str | None = None
    asnname: str | None = None
    country: str | None = None


class _UrlscanResult(_UrlscanModel):
    """One search hit."""

    task: _UrlscanTask
    page: _UrlscanPage | None = None


class _UrlscanSearchAnswer(_UrlscanModel):
    """The search API's answer (urlscan.io search API v1)."""

    results: tuple[_UrlscanResult, ...]


class UrlscanSearch(PageScanSearch):
    """Finds the newest existing public urlscan.io scan of a domain name, within an hourly search budget."""

    def __init__(
        self,
        http_client: HttpClient,
        clock: Clock,
        *,
        max_searches_per_hour: int = DEFAULT_MAX_SEARCHES_PER_HOUR,
    ) -> None:
        self._http_client = http_client
        self._budget = RequestBudget(
            clock, max_request_count=max_searches_per_hour, window_seconds=SECONDS_PER_HOUR
        )

    @override
    def find_page_scan(self, candidate_id: CandidateId, domain_name: DomainName) -> Evidence | None:
        answer = self._search(domain_name)
        if not answer.results:
            return None
        try:
            return _evidence_from(answer.results[0], candidate_id=candidate_id, domain_name=domain_name)
        except InvalidValueError as error:
            raise SourceUnavailableError("urlscan.io search sent an unusable result") from error

    def _search(self, domain_name: DomainName) -> _UrlscanSearchAnswer:
        self._budget.spend()
        query = urlencode({"q": f"domain:{domain_name.value}", "size": "1"}, safe=":")
        response = self._get(Url.parse(f"{URLSCAN_SEARCH_URL}?{query}"))
        if response.status_code != HTTPStatus.OK:
            raise SourceUnavailableError(f"urlscan.io search answered HTTP {response.status_code}")
        try:
            return _UrlscanSearchAnswer.model_validate_json(response.body)
        except ValidationError as error:
            raise SourceUnavailableError("urlscan.io search sent a malformed answer") from error

    def _get(self, url: Url) -> HttpResponse:
        try:
            response = self._http_client.get(url, max_bytes=MAX_RESPONSE_BYTES, headers=SEARCH_HEADERS)
        except RateLimitedError as error:
            self._budget.pause(error.pause_seconds(min_seconds=RATE_LIMIT_PAUSE_SECONDS))
            raise
        if response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
            self._budget.pause(RATE_LIMIT_PAUSE_SECONDS)
            raise RateLimitedError("urlscan.io search answered HTTP 429")
        return response


def _evidence_from(
    result: _UrlscanResult, *, candidate_id: CandidateId, domain_name: DomainName
) -> Evidence | None:
    page = result.page or _UrlscanPage()
    is_submitted_name = _is_within(result.task.domain, domain_name)
    is_final_name = _is_within(page.domain, domain_name)
    if not (is_submitted_name or is_final_name):
        return None
    scanned_at = parse_utc_timestamp(result.task.time)
    page_record = PageRecord(
        candidate_id=candidate_id,
        captured_at=scanned_at,
        title=clean_display_text(page.title, max_length=MAX_TITLE_LENGTH),
        final_url=_parse_optional_url(page.url),
        has_login_form=None,
        urlscan_result_url=_result_page_url(result.task.uuid),
    )
    hosting = _hosting_from(page, candidate_id=candidate_id, scanned_at=scanned_at) if is_final_name else None
    return Evidence(candidate_id=candidate_id, page=page_record, hosting=hosting)


def _hosting_from(
    page: _UrlscanPage, *, candidate_id: CandidateId, scanned_at: datetime
) -> HostingRecord | None:
    ip = _parse_ip(page.ip)
    asn = _parse_asn(page.asn)
    asn_name = clean_display_text(page.asnname, max_length=MAX_NAME_LENGTH)
    country_code = _parse_country_code(page.country)
    if ip is None and asn is None and asn_name is None and country_code is None:
        return None
    return HostingRecord(
        candidate_id=candidate_id,
        ip=ip,
        asn=asn,
        asn_name=asn_name,
        country_code=country_code,
        checked_at=scanned_at,
    )


def _result_page_url(raw_uuid: str) -> Url:
    try:
        scan_id = uuid.UUID(raw_uuid)
    except ValueError as error:
        raise InvalidValueError("urlscan.io result id is not a UUID") from error
    return Url.parse(f"{URLSCAN_RESULT_PAGE_URL_PREFIX}{scan_id}/")


def _is_within(raw_domain_name: str | None, domain_name: DomainName) -> bool:
    if raw_domain_name is None:
        return False
    try:
        return DomainName.parse(raw_domain_name).is_within(domain_name)
    except InvalidValueError:
        return False


def _parse_optional_url(raw: str | None) -> Url | None:
    if raw is None:
        return None
    try:
        return Url.parse(raw)
    except InvalidValueError:
        return None


def _parse_ip(raw: str | None) -> IpAddress | None:
    if raw is None:
        return None
    try:
        return ipaddress.ip_address(raw.strip())
    except ValueError:
        return None


def _parse_asn(raw: str | None) -> int | None:
    if raw is None:
        return None
    match = _ASN_PATTERN.fullmatch(raw.strip())
    if match is None:
        return None
    asn = int(match.group(1))
    return asn if 0 < asn <= MAX_ASN else None


def _parse_country_code(raw: str | None) -> str | None:
    if raw is None:
        return None
    country_code = raw.strip().upper()
    return country_code if _COUNTRY_CODE_PATTERN.fullmatch(country_code) else None
