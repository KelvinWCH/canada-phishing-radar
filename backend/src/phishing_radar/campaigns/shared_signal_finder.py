import ipaddress
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from typing import Final

from phishing_radar.brands.models.brand import Brand
from phishing_radar.campaigns.content_delivery_network_ranges import ContentDeliveryNetworkRanges
from phishing_radar.campaigns.models.campaign import (
    MAX_SIGNAL_VALUE_LENGTH,
    MIN_CAMPAIGN_SIZE,
    SharedSignal,
    SignalKind,
)
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.common.models.url import IpAddress
from phishing_radar.evidence.models.default_page import DefaultPage
from phishing_radar.evidence.models.evidence import Evidence, HostingRecord, PageRecord, RegistrationRecord

DEFAULT_MAX_SHARED_CANDIDATE_COUNT: Final = 20
MIN_TITLE_LENGTH: Final = 6
MAX_BRANDS_PER_SHARED_TITLE: Final = 2
MIN_PERCEPTUAL_HASH_BIT_COUNT: Final = 16
HTML_HASH_PREFIX: Final = "html-sha256:"
SCREENSHOT_HASH_PREFIX: Final = "dhash:"
VALUE_SEPARATOR: Final = " · "

GENERIC_PAGE_TITLES: Final = frozenset(
    {
        "create next app",
        "document",
        "home page",
        "loading...",
        "log in",
        "my blog",
        "please wait...",
        "portal",
        "react app",
        "redirecting...",
        "sign in",
        "untitled",
        "untitled document",
        "vite + react",
        "vite app",
        "welcome",
    }
)

COMMON_REGISTRARS: Final[tuple[str, ...]] = (
    "1&1 ionos",
    "alibaba cloud",
    "cloudflare",
    "dynadot",
    "enom",
    "gandi",
    "gmo internet",
    "go daddy",
    "godaddy",
    "google llc",
    "hostinger",
    "ionos",
    "key-systems",
    "name.com",
    "namecheap",
    "namesilo",
    "network solutions",
    "ovh",
    "pdr ltd",
    "porkbun",
    "publicdomainregistry",
    "register.com",
    "spaceship",
    "squarespace domains",
    "tucows",
    "com laude",
    "csc corporate domains",
    "markmonitor",
    "nom-iq",
    "safenames",
)

_DOMAIN_NAME_TITLE: Final = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+")
_UNROUTABLE_NETWORKS: Final = tuple(
    ipaddress.ip_network(text)
    for text in ("10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
_SIGNAL_KIND_ORDER: Final = {kind: index for index, kind in enumerate(SignalKind)}

type SignalKey = tuple[SignalKind, str]


class SharedSignalFinder:
    """Finds what candidates have in common, leaving out values too common to say who is behind them."""

    def __init__(
        self,
        content_delivery_network_ranges: ContentDeliveryNetworkRanges,
        *,
        brands: Sequence[Brand],
        max_shared_candidate_count: int = DEFAULT_MAX_SHARED_CANDIDATE_COUNT,
    ) -> None:
        if max_shared_candidate_count < MIN_CAMPAIGN_SIZE:
            raise ConfigurationError(f"max_shared_candidate_count must be at least {MIN_CAMPAIGN_SIZE}")
        self._content_delivery_network_ranges = content_delivery_network_ranges
        self._brands = tuple(brands)
        self._max_shared_candidate_count = max_shared_candidate_count

    def find_shared_signals(
        self,
        candidates: Sequence[Candidate],
        evidence_by_candidate_id: Mapping[CandidateId, Evidence],
        certificates: Sequence[Certificate],
    ) -> list[SharedSignal]:
        candidate_by_id = {candidate.candidate_id: candidate for candidate in candidates}
        evidence_by_id = {
            candidate_id: evidence
            for candidate_id, evidence in evidence_by_candidate_id.items()
            if candidate_id in candidate_by_id
        }
        candidate_ids_by_key: defaultdict[SignalKey, set[CandidateId]] = defaultdict(set)
        for key, candidate_id in _certificate_links(candidate_by_id.values(), evidence_by_id, certificates):
            candidate_ids_by_key[key].add(candidate_id)
        over_shared_asns = self._over_shared_asns(evidence_by_id.values())
        over_shared_registrars = self._over_shared_registrars(evidence_by_id.values())
        for candidate_id, evidence in evidence_by_id.items():
            keys = self._evidence_keys(
                candidate_by_id[candidate_id], evidence, over_shared_asns, over_shared_registrars
            )
            for key in keys:
                candidate_ids_by_key[key].add(candidate_id)
        return [
            SharedSignal(kind=kind, value=value, candidate_ids=frozenset(candidate_ids))
            for (kind, value), candidate_ids in sorted(candidate_ids_by_key.items(), key=_signal_order)
            if self._is_worth_linking(kind, candidate_ids, candidate_by_id)
        ]

    def _evidence_keys(
        self,
        candidate: Candidate,
        evidence: Evidence,
        over_shared_asns: frozenset[int],
        over_shared_registrars: frozenset[str],
    ) -> Iterator[SignalKey]:
        hosting = evidence.hosting
        if hosting is not None and not self._is_on_shared_network(hosting):
            if hosting.ip is not None:
                yield SignalKind.IP, str(hosting.ip)
            asn_day = _asn_day(hosting, evidence.registration, over_shared_asns)
            if asn_day is not None:
                yield SignalKind.ASN_DAY, asn_day
        if evidence.page is not None and not self._has_ended_on_brand_site(evidence.page):
            yield from _page_keys(evidence.page)
        registrar_pattern = _registrar_pattern(candidate, evidence.registration, over_shared_registrars)
        if registrar_pattern is not None:
            yield SignalKind.REGISTRAR_PATTERN, registrar_pattern

    def _has_ended_on_brand_site(self, page: PageRecord) -> bool:
        final_domain_name = None if page.final_url is None else page.final_url.domain_name
        return final_domain_name is not None and any(brand.owns(final_domain_name) for brand in self._brands)

    def _is_on_shared_network(self, hosting: HostingRecord) -> bool:
        return hosting.ip is not None and (
            self._content_delivery_network_ranges.includes(hosting.ip) or _is_unroutable(hosting.ip)
        )

    def _over_shared_asns(self, evidence: Iterable[Evidence]) -> frozenset[int]:
        candidate_ids_by_asn: defaultdict[int, set[CandidateId]] = defaultdict(set)
        for item in evidence:
            if item.hosting is not None and item.hosting.asn is not None:
                candidate_ids_by_asn[item.hosting.asn].add(item.candidate_id)
        return frozenset(
            asn
            for asn, candidate_ids in candidate_ids_by_asn.items()
            if len(candidate_ids) > self._max_shared_candidate_count
        )

    def _over_shared_registrars(self, evidence: Iterable[Evidence]) -> frozenset[str]:
        candidate_ids_by_registrar: defaultdict[str, set[CandidateId]] = defaultdict(set)
        for item in evidence:
            registrar_key = _registrar_key(item.registration)
            if registrar_key is not None:
                candidate_ids_by_registrar[registrar_key].add(item.candidate_id)
        return frozenset(
            registrar_key
            for registrar_key, candidate_ids in candidate_ids_by_registrar.items()
            if len(candidate_ids) > self._max_shared_candidate_count
        )

    def _is_worth_linking(
        self,
        kind: SignalKind,
        candidate_ids: set[CandidateId],
        candidate_by_id: Mapping[CandidateId, Candidate],
    ) -> bool:
        if len(candidate_ids) < MIN_CAMPAIGN_SIZE:
            return False
        if kind is SignalKind.CERTIFICATE:
            return True
        if kind is SignalKind.PAGE_TITLE:
            brand_ids = {
                candidate_by_id[candidate_id].lookalike_match.brand_id for candidate_id in candidate_ids
            }
            if len(brand_ids) > MAX_BRANDS_PER_SHARED_TITLE:
                return False
        return len(candidate_ids) <= self._max_shared_candidate_count


def _certificate_links(
    candidates: Iterable[Candidate],
    evidence_by_id: Mapping[CandidateId, Evidence],
    certificates: Sequence[Certificate],
) -> Iterator[tuple[SignalKey, CandidateId]]:
    candidate_id_by_domain_name = {candidate.domain_name: candidate.candidate_id for candidate in candidates}
    for certificate in certificates:
        for domain_name in certificate.domain_names:
            candidate_id = candidate_id_by_domain_name.get(domain_name)
            if candidate_id is not None:
                yield (SignalKind.CERTIFICATE, certificate.fingerprint), candidate_id
    for candidate_id, evidence in evidence_by_id.items():
        if evidence.certificate is not None:
            for domain_name in evidence.certificate.domain_names:
                named_candidate_id = candidate_id_by_domain_name.get(domain_name)
                if named_candidate_id is not None:
                    yield (SignalKind.CERTIFICATE, evidence.certificate.fingerprint), named_candidate_id
            yield (SignalKind.CERTIFICATE, evidence.certificate.fingerprint), candidate_id


def _asn_day(
    hosting: HostingRecord, registration: RegistrationRecord | None, over_shared_asns: frozenset[int]
) -> str | None:
    if hosting.asn is None or hosting.asn in over_shared_asns:
        return None
    if registration is None or registration.registered_on is None:
        return None
    return f"AS{hosting.asn}{VALUE_SEPARATOR}{registration.registered_on.isoformat()}"


def _page_keys(page: PageRecord) -> Iterator[SignalKey]:
    title_key = _title_key(page.title)
    if title_key is None or _is_default_page_title(title_key) or page.visual_default_page is not None:
        return
    if len(title_key) >= MIN_TITLE_LENGTH and title_key not in GENERIC_PAGE_TITLES:
        yield SignalKind.PAGE_TITLE, title_key
    if page.html_sha256 is not None:
        yield SignalKind.PAGE_HASH, f"{HTML_HASH_PREFIX}{page.html_sha256}"
    if page.perceptual_hash is not None and _has_enough_detail(page.perceptual_hash):
        yield SignalKind.PAGE_HASH, f"{SCREENSHOT_HASH_PREFIX}{page.perceptual_hash}"


def _title_key(title: str | None) -> str | None:
    if title is None:
        return None
    return " ".join(title.split()).casefold()[:MAX_SIGNAL_VALUE_LENGTH]


def _is_default_page_title(title_key: str) -> bool:
    return DefaultPage.find(title_key) is not None or _DOMAIN_NAME_TITLE.fullmatch(title_key) is not None


def _has_enough_detail(perceptual_hash: str) -> bool:
    return int(perceptual_hash, 16).bit_count() >= MIN_PERCEPTUAL_HASH_BIT_COUNT


def _registrar_pattern(
    candidate: Candidate, registration: RegistrationRecord | None, over_shared_registrars: frozenset[str]
) -> str | None:
    registrar_key = _registrar_key(registration)
    if (
        registrar_key is None
        or registrar_key.startswith(COMMON_REGISTRARS)
        or registrar_key in over_shared_registrars
    ):
        return None
    match = candidate.lookalike_match
    parts = (registrar_key, match.brand_id, match.match_kind, f".{candidate.domain_name.labels[-1]}")
    return VALUE_SEPARATOR.join(parts)[:MAX_SIGNAL_VALUE_LENGTH]


def _registrar_key(registration: RegistrationRecord | None) -> str | None:
    if registration is None or registration.registrar_name is None:
        return None
    return " ".join(registration.registrar_name.split()).casefold()


def _is_unroutable(ip: IpAddress) -> bool:
    if ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        return True
    return any(ip.version == network.version and ip in network for network in _UNROUTABLE_NETWORKS)


def _signal_order(item: tuple[SignalKey, set[CandidateId]]) -> tuple[int, str]:
    (kind, value), _ = item
    return _SIGNAL_KIND_ORDER[kind], value
