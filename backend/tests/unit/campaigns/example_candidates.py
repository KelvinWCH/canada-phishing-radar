import hashlib
import ipaddress
from collections.abc import Iterable
from datetime import UTC, date, datetime

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import Evidence, HostingRecord, PageRecord, RegistrationRecord
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from tests.examples.fictional_brands import build_brand

CHECKED_AT = datetime(2026, 12, 9, 4, 0, tzinfo=UTC)
EXAMPLE_BANK = BrandId("example-bank")
BRANDS = (build_brand("Example Bank", official=("examplebank.test",), keywords=("examplebank",)),)
REGISTERED_ON = date(2026, 12, 1)


def make_candidate(
    name: str, *, brand_id: BrandId = EXAMPLE_BANK, match_kind: MatchKind = MatchKind.COMBO
) -> Candidate:
    """A candidate for ``name`` that imitates Example Bank."""
    domain_name = DomainName(name)
    return Candidate(
        domain_name=domain_name,
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=brand_id,
            match_kind=match_kind,
            matched_text="examplebank",
            similarity_ratio=0.9,
        ),
        first_seen_at=CHECKED_AT,
        last_seen_at=CHECKED_AT,
        sources=frozenset({SightingSource.CERTIFICATE_STREAM}),
        sighting_count=1,
    )


def make_candidates(count: int, *, top_level_domain: str = "test") -> list[Candidate]:
    """``count`` candidates named ``examplebank-login<n>.<top_level_domain>``."""
    return [make_candidate(f"examplebank-login{number}.{top_level_domain}") for number in range(count)]


def hosted_at(
    candidate: Candidate, ip: str | None, *, asn: int | None = None, registered_on: date | None = None
) -> Evidence:
    """Evidence that ``candidate`` is hosted at ``ip`` in ``asn``, optionally with a registration date."""
    hosting = HostingRecord(
        candidate_id=candidate.candidate_id,
        ip=None if ip is None else ipaddress.ip_address(ip),
        asn=asn,
        asn_name=None if asn is None else "EXAMPLE-HOSTING-AS",
        country_code="CA",
        checked_at=CHECKED_AT,
    )
    registration = None
    if registered_on is not None:
        registration = registration_for(candidate, registered_on=registered_on)
    return Evidence(candidate_id=candidate.candidate_id, hosting=hosting, registration=registration)


def registration_for(
    candidate: Candidate, *, registered_on: date | None = None, registrar_name: str | None = None
) -> RegistrationRecord:
    """An RDAP registration record for ``candidate``."""
    return RegistrationRecord(
        domain_name=candidate.domain_name,
        registered_on=registered_on,
        registrar_name=registrar_name,
        checked_at=CHECKED_AT,
    )


def registered_with(candidate: Candidate, registrar_name: str) -> Evidence:
    """Evidence that ``candidate`` was registered through ``registrar_name``."""
    return Evidence(
        candidate_id=candidate.candidate_id,
        registration=registration_for(candidate, registrar_name=registrar_name),
    )


def showing(
    candidate: Candidate,
    *,
    title: str | None = None,
    html_sha256: str | None = None,
    perceptual_hash: str | None = None,
    final_url: str | None = None,
) -> Evidence:
    """Evidence of what ``candidate``'s page showed, and where it ended up when ``final_url`` is given."""
    page = PageRecord(
        candidate_id=candidate.candidate_id,
        captured_at=CHECKED_AT,
        title=title,
        final_url=None if final_url is None else Url.parse(final_url),
        has_login_form=None,
        html_sha256=html_sha256,
        perceptual_hash=perceptual_hash,
    )
    return Evidence(candidate_id=candidate.candidate_id, page=page)


def certificate_naming(candidates: Iterable[Candidate], *, label: str = "certificate") -> Certificate:
    """A certificate covering every candidate's domain name, with a fingerprint derived from ``label``."""
    return Certificate(
        fingerprint=hashlib.sha256(label.encode("utf-8")).hexdigest(),
        domain_names=frozenset(candidate.domain_name for candidate in candidates),
        issuer_name="Example Test CA",
        not_before=None,
        not_after=None,
        seen_at=CHECKED_AT,
    )


def combined(first: Evidence, *others: Evidence) -> Evidence:
    """One candidate's evidence parts from several records merged into one."""
    records = (first, *others)
    return Evidence(
        candidate_id=first.candidate_id,
        registration=next((item.registration for item in records if item.registration is not None), None),
        hosting=next((item.hosting for item in records if item.hosting is not None), None),
        page=next((item.page for item in records if item.page is not None), None),
        certificate=next((item.certificate for item in records if item.certificate is not None), None),
    )


def by_candidate_id(evidence: Iterable[Evidence]) -> dict[CandidateId, Evidence]:
    """Evidence keyed by candidate id, as the campaign builder takes it."""
    return {item.candidate_id: item for item in evidence}


def ids_of(candidates: Iterable[Candidate]) -> frozenset[CandidateId]:
    """The candidates' ids."""
    return frozenset(candidate.candidate_id for candidate in candidates)
