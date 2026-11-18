import logging
import time
from collections.abc import Callable, Mapping
from datetime import UTC, date, datetime, timedelta
from http import HTTPStatus
from types import MappingProxyType
from typing import Final, override

from pydantic import BaseModel, ConfigDict, Field, JsonValue, ValidationError

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.display_text import clean_display_text
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError, RateLimitedError, SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.interfaces.registration_lookup import RegistrationLookup
from phishing_radar.evidence.models.evidence import MAX_NAME_LENGTH, RegistrationRecord
from phishing_radar.evidence.rdap_bootstrap import IANA_RDAP_BOOTSTRAP_URL, RdapBootstrap
from phishing_radar.evidence.request_pacer import RequestPacer
from phishing_radar.http.interfaces.http_client import HttpClient, HttpResponse

MIN_SECONDS_BETWEEN_REQUESTS: Final = 1.0
RATE_LIMIT_PAUSE_SECONDS: Final = 600.0
BOOTSTRAP_MAX_AGE: Final = timedelta(days=1)
BOOTSTRAP_RETRY_AFTER_FAILURE: Final = timedelta(hours=1)
MAX_BOOTSTRAP_BYTES: Final = 2_000_000
MAX_RESPONSE_BYTES: Final = 1_000_000
RDAP_HEADERS: Final[Mapping[str, str]] = MappingProxyType({"Accept": "application/rdap+json"})
REGISTRATION_EVENT: Final = "registration"
REGISTRAR_ROLE: Final = "registrar"
_JCARD_HEADER: Final = "vcard"
_JCARD_PART_COUNT: Final = 2
_JCARD_PROPERTY_MIN_LENGTH: Final = 4
_JCARD_FULL_NAME: Final = "fn"
_OK_STATUSES: Final = frozenset({HTTPStatus.OK, HTTPStatus.NOT_MODIFIED})

_LOGGER: Final = logging.getLogger(__name__)


class _RdapEvent(BaseModel):
    """One RFC 9083 event, such as ``{"eventAction": "registration", "eventDate": "..."}``."""

    model_config = ConfigDict(frozen=True, strict=True, extra="ignore")

    event_action: str = Field(alias="eventAction")
    event_date: str | None = Field(default=None, alias="eventDate")


class _RdapEntity(BaseModel):
    """An RFC 9083 entity, such as the registrar, with its jCard (RFC 7095) contact card."""

    model_config = ConfigDict(frozen=True, strict=True, extra="ignore")

    roles: tuple[str, ...] = ()
    vcard_array: tuple[JsonValue, ...] | None = Field(default=None, alias="vcardArray")


class _RdapDomain(BaseModel):
    """The parts of an RFC 9083 domain object we read."""

    model_config = ConfigDict(frozen=True, strict=True, extra="ignore")

    events: tuple[_RdapEvent, ...] = ()
    entities: tuple[_RdapEntity, ...] = ()


class RdapLookup(RegistrationLookup):
    """Looks up registrable domain names on the RDAP server the IANA bootstrap file names for their TLD."""

    def __init__(
        self, http_client: HttpClient, clock: Clock, sleep: Callable[[float], None] = time.sleep
    ) -> None:
        self._http_client = http_client
        self._clock = clock
        self._pacer = RequestPacer(clock, sleep, min_interval_seconds=MIN_SECONDS_BETWEEN_REQUESTS)
        self._bootstrap: RdapBootstrap | None = None
        self._bootstrap_refresh_at: datetime | None = None

    @override
    def find_registration(self, domain_name: DomainName) -> RegistrationRecord | None:
        base_url = self._current_bootstrap().find_base_url(domain_name)
        if base_url is None:
            return None
        url = Url.parse(f"{base_url}domain/{domain_name.value}")
        response = self._fetch(url)
        if response.status_code == HTTPStatus.NOT_FOUND:
            return None
        if response.status_code != HTTPStatus.OK:
            raise SourceUnavailableError(f"RDAP server {url.host} answered HTTP {response.status_code}")
        try:
            rdap_domain = _RdapDomain.model_validate_json(response.body)
        except ValidationError as error:
            raise SourceUnavailableError(f"RDAP server {url.host} sent a malformed answer") from error
        return RegistrationRecord(
            domain_name=domain_name,
            registered_on=_registration_date(rdap_domain.events),
            registrar_name=_registrar_name(rdap_domain.entities),
            checked_at=self._clock.now(),
        )

    def _fetch(self, url: Url) -> HttpResponse:
        self._pacer.wait_for_turn(url.host)
        try:
            response = self._http_client.get(url, max_bytes=MAX_RESPONSE_BYTES, headers=RDAP_HEADERS)
        except RateLimitedError as error:
            self._pacer.pause(url.host, seconds=error.pause_seconds(min_seconds=RATE_LIMIT_PAUSE_SECONDS))
            raise
        if response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
            self._pacer.pause(url.host, seconds=RATE_LIMIT_PAUSE_SECONDS)
            raise RateLimitedError(f"RDAP server {url.host} answered HTTP 429")
        return response

    def _current_bootstrap(self) -> RdapBootstrap:
        now = self._clock.now()
        if (
            self._bootstrap is not None
            and self._bootstrap_refresh_at is not None
            and now < self._bootstrap_refresh_at
        ):
            return self._bootstrap
        try:
            bootstrap = self._download_bootstrap()
        except SourceUnavailableError:
            if self._bootstrap is None:
                raise
            _LOGGER.warning("RDAP bootstrap refresh failed; keeping the copy from earlier", exc_info=True)
            self._bootstrap_refresh_at = now + BOOTSTRAP_RETRY_AFTER_FAILURE
            return self._bootstrap
        self._bootstrap = bootstrap
        self._bootstrap_refresh_at = now + BOOTSTRAP_MAX_AGE
        return bootstrap

    def _download_bootstrap(self) -> RdapBootstrap:
        response = self._http_client.get(
            Url.parse(IANA_RDAP_BOOTSTRAP_URL), max_bytes=MAX_BOOTSTRAP_BYTES, use_cache=True
        )
        if response.status_code not in _OK_STATUSES:
            raise SourceUnavailableError(f"RDAP bootstrap answered HTTP {response.status_code}")
        try:
            return RdapBootstrap.parse(response.body)
        except InvalidValueError as error:
            raise SourceUnavailableError("RDAP bootstrap file is unusable") from error


def _registration_date(events: tuple[_RdapEvent, ...]) -> date | None:
    registration_dates = [
        moment.date()
        for event in events
        if event.event_action.strip().lower() == REGISTRATION_EVENT
        and (moment := _parse_event_date(event.event_date)) is not None
    ]
    return min(registration_dates, default=None)


def _parse_event_date(text: str | None) -> datetime | None:
    if text is None:
        return None
    try:
        moment = datetime.fromisoformat(text.strip())
        return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def _registrar_name(entities: tuple[_RdapEntity, ...]) -> str | None:
    for entity in entities:
        if REGISTRAR_ROLE in (role.strip().lower() for role in entity.roles) and entity.vcard_array:
            name = clean_display_text(_jcard_full_name(entity.vcard_array), max_length=MAX_NAME_LENGTH)
            if name is not None:
                return name
    return None


def _jcard_full_name(vcard_array: tuple[JsonValue, ...]) -> str | None:
    if len(vcard_array) < _JCARD_PART_COUNT or vcard_array[0] != _JCARD_HEADER:
        return None
    properties = vcard_array[1]
    if not isinstance(properties, list):
        return None
    for vcard_property in properties:
        if (
            isinstance(vcard_property, list)
            and len(vcard_property) >= _JCARD_PROPERTY_MIN_LENGTH
            and vcard_property[0] == _JCARD_FULL_NAME
            and isinstance(vcard_property[3], str)
        ):
            return vcard_property[3]
    return None
