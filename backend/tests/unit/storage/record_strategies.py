import dataclasses
import string
from datetime import UTC, datetime, timedelta
from typing import Final

from hypothesis import strategies as st

from phishing_radar.brand_matching.models.match_thresholds import MAX_MARGIN, MatchThresholds
from phishing_radar.brand_matching.models.resemblance_map import ResemblanceMap
from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.brand_matching.models.visual_closeness import (
    BrandCloseness,
    DefaultPageCloseness,
    VisualCloseness,
)
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import Candidate, candidate_id_for
from phishing_radar.candidates.models.sighting import CERTIFICATE_LOG_SOURCES, Sighting, SightingSource
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.job_run import JobRun, JobState, SourceFetch, SourceState
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind
from phishing_radar.evidence.models.evidence import (
    MAX_ASN,
    HostingRecord,
    PageCodeRecord,
    PageRecord,
    PageVisitRecord,
    RegistrationRecord,
    VisualBrandMatch,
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
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning, RegulatorWarningKind
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore, ScoreReason

MAX_INT64: Final = 2**63 - 1

UTC_TIMES: Final = st.datetimes(
    min_value=datetime(1, 1, 2),  # noqa: DTZ001
    max_value=datetime(9999, 12, 30),  # noqa: DTZ001
    timezones=st.just(UTC),
)
RECENT_UTC_TIMES: Final = st.datetimes(
    min_value=datetime(2026, 12, 1),  # noqa: DTZ001
    max_value=datetime(2026, 12, 8, 23, 59),  # noqa: DTZ001
    timezones=st.just(UTC),
)
RATIOS: Final = st.floats(min_value=0.0, max_value=1.0)
BRAND_IDS: Final = st.sampled_from([BrandId("example-bank"), BrandId("maple-trust"), BrandId("northwind")])

_ASCII_LABELS: Final = st.from_regex(r"[a-z][a-z0-9]{0,8}(-[a-z0-9]{1,5})?", fullmatch=True)
_ASCII_DOMAIN_NAMES: Final = st.builds(
    lambda labels, suffix: DomainName(".".join([*labels, suffix])),
    st.lists(_ASCII_LABELS, min_size=1, max_size=3),
    st.sampled_from(["test", "example.com"]),
)
_UNICODE_DOMAIN_NAMES: Final = st.text(alphabet="abcdeéüöñ", min_size=1, max_size=10).map(
    lambda label: DomainName.parse(f"{label}.test")
)
DOMAIN_NAMES: Final = st.one_of(_ASCII_DOMAIN_NAMES, _UNICODE_DOMAIN_NAMES)
CANDIDATE_IDS: Final = DOMAIN_NAMES.map(candidate_id_for)

_URL_HOSTS: Final = st.one_of(
    DOMAIN_NAMES.map(str),
    st.ip_addresses(v=4).map(str),
    st.ip_addresses(v=6).map(lambda ip: f"[{ip}]"),
)
_PATH_CHARACTERS: Final = string.ascii_letters + string.digits + "-._~%!$&'()*+,;=:@/üé"


@st.composite
def urls(draw: st.DrawFn) -> Url:
    """URLs the way ``Url.parse`` makes them, with domain or IP hosts, ports, Unicode paths and queries."""
    scheme = draw(st.sampled_from(["http", "https"]))
    host = draw(_URL_HOSTS)
    port = draw(st.none() | st.integers(min_value=1, max_value=65535))
    path = "/" + draw(st.text(_PATH_CHARACTERS, max_size=20))
    query = draw(st.text(_PATH_CHARACTERS + "?", max_size=20))
    port_text = "" if port is None else f":{port}"
    query_text = f"?{query}" if query else ""
    return Url.parse(f"{scheme}://{host}{port_text}{path}{query_text}")


def texts(max_size: int) -> st.SearchStrategy[str]:
    """Any Unicode text (control characters included) that isn't blank."""
    return st.text(min_size=1, max_size=max_size).filter(lambda text: bool(text.strip()))


def _hex(length: int) -> st.SearchStrategy[str]:
    return st.from_regex(f"[0-9a-f]{{{length}}}", fullmatch=True)


SIGHTINGS: Final = st.builds(
    Sighting,
    domain_name=DOMAIN_NAMES,
    source=st.sampled_from(SightingSource),
    seen_at=UTC_TIMES,
    url=st.none() | urls(),
)

REPORTED_URLS: Final = st.builds(
    ReportedUrl,
    url=urls(),
    source=st.sampled_from([source for source in SightingSource if source not in CERTIFICATE_LOG_SOURCES]),
    seen_at=UTC_TIMES,
    reported_at=st.none() | UTC_TIMES,
    target_text=st.none() | st.text(max_size=120),
)

CERTIFICATES: Final = st.builds(
    Certificate,
    fingerprint=_hex(40) | _hex(64),
    domain_names=st.frozensets(DOMAIN_NAMES, min_size=1, max_size=4),
    issuer_name=st.none() | st.text(max_size=200),
    not_before=st.none() | UTC_TIMES,
    not_after=st.none() | UTC_TIMES,
    seen_at=UTC_TIMES,
    log_name=st.none() | st.text(max_size=60),
)

REGISTRATION_RECORDS: Final = st.builds(
    RegistrationRecord,
    domain_name=DOMAIN_NAMES,
    registered_on=st.none() | st.dates(),
    registrar_name=st.none() | texts(200),
    checked_at=UTC_TIMES,
)

HOSTING_RECORDS: Final = st.builds(
    HostingRecord,
    candidate_id=CANDIDATE_IDS,
    ip=st.none() | st.ip_addresses(),
    asn=st.none() | st.integers(min_value=1, max_value=MAX_ASN),
    asn_name=st.none() | texts(200),
    country_code=st.none() | st.from_regex(r"[A-Z]{2}", fullmatch=True),
    checked_at=UTC_TIMES,
)

PAGE_RECORDS: Final = st.builds(
    PageRecord,
    candidate_id=CANDIDATE_IDS,
    captured_at=UTC_TIMES,
    title=st.none() | texts(300),
    final_url=st.none() | urls(),
    has_login_form=st.none() | st.booleans(),
    form_action_domain_names=st.frozensets(DOMAIN_NAMES, max_size=3),
    html_sha256=st.none() | _hex(64),
    perceptual_hash=st.none() | _hex(16),
    capture_id=st.none() | _hex(16).map(parse_capture_id),
    urlscan_result_url=st.none()
    | st.uuids().map(lambda uuid: Url.parse(f"https://urlscan.io/result/{uuid}/")),
    visual_brand_match=st.none() | st.builds(VisualBrandMatch, brand_id=BRAND_IDS, similarity_ratio=RATIOS),
)

PAGE_CODE_RECORDS: Final = st.builds(
    PageCodeRecord,
    candidate_id=CANDIDATE_IDS,
    capture_id=_hex(16).map(parse_capture_id),
    captured_at=UTC_TIMES,
    signs=st.none() | st.frozensets(st.sampled_from(PageCodeSign)),
    loaded_from_domain_names=st.frozensets(DOMAIN_NAMES, max_size=5),
)

_REDIRECT_STEPS: Final = st.builds(
    RedirectStep,
    domain_name=DOMAIN_NAMES,
    method=st.just(RedirectMethod.HTTP),
    http_status=st.sampled_from(sorted(REDIRECT_STATUSES)),
) | st.builds(
    RedirectStep, domain_name=DOMAIN_NAMES, method=st.just(RedirectMethod.PAGE), http_status=st.none()
)

PAGE_VISIT_RECORDS: Final = st.builds(
    PageVisitRecord,
    candidate_id=CANDIDATE_IDS,
    capture_id=_hex(16).map(parse_capture_id),
    captured_at=UTC_TIMES,
    redirect_steps=st.none() | st.lists(_REDIRECT_STEPS, max_size=MAX_REDIRECT_STEPS).map(tuple),
    site_builders=st.none() | st.frozensets(st.sampled_from(SiteBuilder)),
)

_COSINE_SIMILARITIES: Final = st.floats(min_value=-1.0, max_value=1.0)
_PAGE_SOURCES: Final = st.from_regex(r"[a-z]{1,16}:[0-9a-z-]{1,64}", fullmatch=True)
_MATCH_THRESHOLDS: Final = st.builds(
    MatchThresholds,
    min_similarity=RATIOS,
    min_margin_over_unbranded=st.floats(min_value=0.0, max_value=MAX_MARGIN),
    min_margin_over_next_brand=st.floats(min_value=0.0, max_value=MAX_MARGIN),
    min_default_page_similarity=RATIOS,
)
_DEFAULT_PAGE_CLOSENESSES: Final = st.builds(
    DefaultPageCloseness,
    source=_PAGE_SOURCES,
    default_page=st.builds(
        DefaultPage,
        kind=st.sampled_from(DefaultPageKind),
        product_name=st.none() | st.text(min_size=1, max_size=40),
    ),
    similarity_ratio=_COSINE_SIMILARITIES,
)


@st.composite
def _visual_brand_checks(draw: st.DrawFn) -> VisualBrandCheck:
    brand_ids = draw(st.lists(BRAND_IDS, min_size=1, max_size=3, unique=True))
    similarities = sorted(
        draw(st.lists(_COSINE_SIMILARITIES, min_size=len(brand_ids), max_size=len(brand_ids)))
    )
    brands = tuple(
        BrandCloseness(brand_id=brand_id, reference_source=draw(_PAGE_SOURCES), similarity_ratio=similarity)
        for brand_id, similarity in zip(brand_ids, reversed(similarities), strict=True)
    )
    has_unbranded = draw(st.booleans())
    default_page = draw(st.none() | _DEFAULT_PAGE_CLOSENESSES)
    thresholds = draw(_MATCH_THRESHOLDS)
    if default_page is None and draw(st.booleans()):
        thresholds = dataclasses.replace(thresholds, min_default_page_similarity=None)
    closest = brands[0]
    column_count, row_count = draw(st.integers(1, 4)), draw(st.integers(1, 4))
    resemblance_map = draw(
        st.none()
        | st.builds(
            ResemblanceMap,
            brand_id=st.just(closest.brand_id),
            reference_source=st.just(closest.reference_source),
            column_count=st.just(column_count),
            row_count=st.just(row_count),
            similarity_drops=st.lists(
                st.floats(min_value=-MAX_MARGIN, max_value=MAX_MARGIN),
                min_size=column_count * row_count,
                max_size=column_count * row_count,
            ).map(tuple),
        )
    )
    return VisualBrandCheck(
        capture_id=draw(_hex(16).map(parse_capture_id)),
        candidate_id=draw(CANDIDATE_IDS),
        checked_at=draw(UTC_TIMES),
        matcher_version=draw(st.from_regex(r"[0-9a-z][0-9a-z.-]{0,63}", fullmatch=True)),
        closeness=VisualCloseness(
            brands=brands,
            unbranded_similarity_ratio=draw(_COSINE_SIMILARITIES) if has_unbranded else None,
            unbranded_source=draw(_PAGE_SOURCES) if has_unbranded else None,
            thresholds=thresholds,
            default_page=default_page,
        ),
        resemblance_map=resemblance_map,
    )


VISUAL_BRAND_CHECKS: Final = _visual_brand_checks()

SCORE_REASONS: Final = st.builds(
    ScoreReason,
    feature=st.from_regex(r"[a-z][a-z0-9_]{0,20}", fullmatch=True),
    label=texts(60),
    contribution=st.floats(allow_nan=False, allow_infinity=False),
)

RISK_SCORES: Final = st.builds(
    RiskScore,
    candidate_id=CANDIDATE_IDS,
    value=RATIOS,
    level=st.sampled_from(RiskLevel),
    reasons=st.lists(SCORE_REASONS, max_size=6).map(tuple),
    model_version=texts(40),
    scored_at=UTC_TIMES,
)

REGULATOR_WARNINGS: Final = st.builds(
    RegulatorWarning,
    regulator=texts(40),
    kind=st.sampled_from(RegulatorWarningKind),
    title=texts(300),
    published_on=st.dates(),
    url=urls(),
    named_domain_names=st.frozensets(DOMAIN_NAMES, max_size=3),
)


@st.composite
def job_runs(draw: st.DrawFn) -> JobRun:
    """Job runs, running (no finish time) or finished."""
    started_at = draw(RECENT_UTC_TIMES)
    duration = draw(st.none() | st.timedeltas(min_value=timedelta(0), max_value=timedelta(days=2)))
    return JobRun(
        job_name=draw(texts(40)),
        state=draw(st.sampled_from(JobState)),
        started_at=started_at,
        finished_at=None if duration is None else started_at + duration,
        item_count=draw(st.none() | st.integers(min_value=0, max_value=MAX_INT64)),
        message=draw(st.none() | st.text(max_size=200)),
    )


SOURCE_FETCHES: Final = st.builds(
    SourceFetch,
    source_id=texts(40),
    state=st.sampled_from(SourceState),
    fetched_at=UTC_TIMES,
    item_count=st.integers(min_value=0, max_value=MAX_INT64),
    skipped_line_count=st.integers(min_value=0, max_value=MAX_INT64),
    message=st.none() | st.text(max_size=200),
)


@st.composite
def certificate_stream_minutes(draw: st.DrawFn) -> CertificateStreamMinute:
    """Minutes with any counts, at most as many candidate certificates as certificates."""
    certificate_count = draw(st.integers(min_value=0, max_value=MAX_INT64))
    return CertificateStreamMinute(
        minute_start=draw(UTC_TIMES).replace(second=0, microsecond=0),
        certificate_count=certificate_count,
        candidate_certificate_count=draw(st.integers(min_value=0, max_value=certificate_count)),
    )


@st.composite
def candidates(
    draw: st.DrawFn,
    domain_names: st.SearchStrategy[DomainName] = DOMAIN_NAMES,
    times: st.SearchStrategy[datetime] = RECENT_UTC_TIMES,
) -> Candidate:
    """Candidates whose match is for their own name, seen over a span of time."""
    domain_name = draw(domain_names)
    first_seen_at, last_seen_at = sorted([draw(times), draw(times)])
    return Candidate(
        domain_name=domain_name,
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=draw(BRAND_IDS),
            match_kind=draw(st.sampled_from(MatchKind)),
            matched_text=draw(texts(253)),
            similarity_ratio=draw(RATIOS),
        ),
        first_seen_at=first_seen_at,
        last_seen_at=last_seen_at,
        sources=draw(st.frozensets(st.sampled_from(SightingSource), min_size=1)),
        sighting_count=draw(st.integers(min_value=1, max_value=1_000_000)),
    )
