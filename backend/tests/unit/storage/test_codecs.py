import tempfile
from collections import Counter
from datetime import UTC, date, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from phishing_radar.brand_matching.models.resemblance_map import ResemblanceMap
from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.brand_matching.models.visual_closeness import BrandCloseness, VisualCloseness
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import Candidate, candidate_id_for
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.job_run import JobRun, JobState, SourceFetch, SourceState
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import (
    HostingRecord,
    PageCodeRecord,
    PageRecord,
    PageVisitRecord,
    RegistrationRecord,
    VisualBrandMatch,
    parse_capture_id,
)
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.evidence.models.redirect_step import RedirectMethod, RedirectStep
from phishing_radar.evidence.models.site_builder import SiteBuilder
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning, RegulatorWarningKind
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore, ScoreReason
from phishing_radar.storage.candidate_codec import CandidateCodec
from phishing_radar.storage.certificate_codec import CertificateCodec
from phishing_radar.storage.certificate_stream_minute_codec import CertificateStreamMinuteCodec
from phishing_radar.storage.hosting_record_codec import HostingRecordCodec
from phishing_radar.storage.job_run_codec import JobRunCodec
from phishing_radar.storage.page_code_record_codec import PageCodeRecordCodec
from phishing_radar.storage.page_record_codec import PageRecordCodec
from phishing_radar.storage.page_visit_record_codec import PageVisitRecordCodec
from phishing_radar.storage.parquet_record_store import ParquetRecordStore
from phishing_radar.storage.record_codec import RecordCodec
from phishing_radar.storage.registration_record_codec import RegistrationRecordCodec
from phishing_radar.storage.regulator_warning_codec import RegulatorWarningCodec
from phishing_radar.storage.reported_url_codec import ReportedUrlCodec
from phishing_radar.storage.risk_score_codec import RiskScoreCodec
from phishing_radar.storage.sighting_codec import SightingCodec
from phishing_radar.storage.source_fetch_codec import SourceFetchCodec
from phishing_radar.storage.visual_brand_check_codec import VisualBrandCheckCodec
from tests.fakes.fake_clock import FakeClock
from tests.fakes.visual_closeness_examples import EXAMPLE_THRESHOLDS, OWN_PAGE_SOURCE, closeness_at
from tests.unit.storage import record_strategies

SEEN_AT = datetime(2026, 12, 8, 14, 30, 15, 123456, tzinfo=UTC)
LATER = SEEN_AT + timedelta(hours=3)
ASCII_NAME = DomainName("login.examplebank-secure.test")
PUNYCODE_NAME = DomainName.parse("exämple-bank.test")
CANDIDATE_ID = candidate_id_for(ASCII_NAME)
URLSCAN_RESULT_URL = Url.parse("https://urlscan.io/result/0b5e1f0e-4c1d-4a8e-9a43-3f7b8d6e2c11/")

SIGHTINGS = [
    Sighting(domain_name=ASCII_NAME, source=SightingSource.CERTIFICATE_STREAM, seen_at=SEEN_AT),
    Sighting(
        domain_name=PUNYCODE_NAME,
        source=SightingSource.OPENPHISH,
        seen_at=LATER,
        url=Url.parse("https://exämple-bank.test:8443/connexion/é?next=/compte&x=1"),
    ),
    Sighting(
        domain_name=ASCII_NAME,
        source=SightingSource.PHISHUNT,
        seen_at=LATER,
        url=Url.parse("http://[2001:db8::1]/login"),
    ),
]
REPORTED_URLS = [
    ReportedUrl(url=Url.parse("http://192.0.2.7/verify"), source=SightingSource.PHISHUNT, seen_at=SEEN_AT),
    ReportedUrl(
        url=Url.parse("https://exämple-bank.test/sécurité?id=7"),
        source=SightingSource.PHISHTANK,
        seen_at=LATER,
        reported_at=SEEN_AT - timedelta(days=2),
        target_text="Banque Exemple — 例",
    ),
]
CERTIFICATES = [
    Certificate(
        fingerprint="ab" * 20,
        domain_names=frozenset({ASCII_NAME}),
        issuer_name=None,
        not_before=None,
        not_after=None,
        seen_at=SEEN_AT,
    ),
    Certificate(
        fingerprint="0f" * 32,
        domain_names=frozenset({ASCII_NAME, PUNYCODE_NAME, DomainName("www.example.com")}),
        issuer_name="Example Issuing CA R3",
        not_before=SEEN_AT - timedelta(days=1),
        not_after=SEEN_AT + timedelta(days=89),
        seen_at=LATER,
        log_name="Example Log 2026h2",
    ),
]
REGISTRATION_RECORDS = [
    RegistrationRecord(domain_name=ASCII_NAME, registered_on=None, registrar_name=None, checked_at=SEEN_AT),
    RegistrationRecord(
        domain_name=PUNYCODE_NAME,
        registered_on=date(2026, 12, 6),
        registrar_name="Registraire Exemple Inc. 例",
        checked_at=LATER,
    ),
]
HOSTING_RECORDS = [
    HostingRecord(
        candidate_id=CANDIDATE_ID, ip=None, asn=None, asn_name=None, country_code=None, checked_at=SEEN_AT
    ),
    HostingRecord(
        candidate_id=CANDIDATE_ID,
        ip=ip_address("198.51.100.23"),
        asn=4_294_967_295,
        asn_name="EXAMPLE-NET",
        country_code="CA",
        checked_at=LATER,
    ),
    HostingRecord(
        candidate_id=candidate_id_for(PUNYCODE_NAME),
        ip=ip_address("2001:db8::17"),
        asn=64500,
        asn_name="Exemple Hébergement",
        country_code="FR",
        checked_at=LATER,
    ),
]
PAGE_RECORDS = [
    PageRecord(
        candidate_id=CANDIDATE_ID, captured_at=SEEN_AT, title=None, final_url=None, has_login_form=None
    ),
    PageRecord(
        candidate_id=CANDIDATE_ID,
        captured_at=LATER,
        title="Connexion — Banque Exemple 🔒",
        final_url=Url.parse("https://login.examplebank-secure.test/session?step=2"),
        has_login_form=True,
        form_action_domain_names=frozenset({PUNYCODE_NAME, DomainName("collect.example.com")}),
        html_sha256="9f" * 32,
        perceptual_hash="c3" * 8,
        capture_id=parse_capture_id("0123456789abcdef"),
        urlscan_result_url=URLSCAN_RESULT_URL,
        visual_brand_match=VisualBrandMatch(brand_id=BrandId("example-bank"), similarity_ratio=0.93),
    ),
    PageRecord(
        candidate_id=CANDIDATE_ID,
        captured_at=LATER,
        title="Sign in",
        final_url=None,
        has_login_form=False,
        urlscan_result_url=URLSCAN_RESULT_URL,
    ),
]
PAGE_CODE_RECORDS = [
    PageCodeRecord(
        candidate_id=CANDIDATE_ID,
        capture_id=parse_capture_id("0123456789abcdef"),
        captured_at=LATER,
        signs=frozenset({PageCodeSign.SENDS_TO_CHAT_APP, PageCodeSign.HIDES_ITS_CODE}),
        loaded_from_domain_names=frozenset({PUNYCODE_NAME, DomainName("cdn.example.com")}),
    ),
    PageCodeRecord(
        candidate_id=CANDIDATE_ID,
        capture_id=parse_capture_id("00000000000000aa"),
        captured_at=SEEN_AT,
        signs=None,
        loaded_from_domain_names=frozenset(),
    ),
]
PAGE_VISIT_RECORDS = [
    PageVisitRecord(
        candidate_id=CANDIDATE_ID,
        capture_id=parse_capture_id("0123456789abcdef"),
        captured_at=LATER,
        redirect_steps=(
            RedirectStep(domain_name=PUNYCODE_NAME, method=RedirectMethod.HTTP, http_status=301),
            RedirectStep(
                domain_name=DomainName("www.example.com"), method=RedirectMethod.PAGE, http_status=None
            ),
        ),
        site_builders=frozenset({SiteBuilder.LOVABLE, SiteBuilder.WIX}),
    ),
    PageVisitRecord(
        candidate_id=CANDIDATE_ID,
        capture_id=parse_capture_id("00000000000000aa"),
        captured_at=SEEN_AT,
        redirect_steps=None,
        site_builders=None,
    ),
    PageVisitRecord(
        candidate_id=CANDIDATE_ID,
        capture_id=parse_capture_id("00000000000000ab"),
        captured_at=SEEN_AT,
        redirect_steps=(),
        site_builders=frozenset(),
    ),
]
RISK_SCORES = [
    RiskScore(
        candidate_id=CANDIDATE_ID,
        value=0.0,
        level=RiskLevel.LOW,
        reasons=(),
        model_version="risk-model-v1",
        scored_at=SEEN_AT,
    ),
    RiskScore(
        candidate_id=CANDIDATE_ID,
        value=0.97,
        level=RiskLevel.HIGH,
        reasons=(
            ScoreReason(feature="brand_with_phishing_word", label="Brand word + 'login'", contribution=2.5),
            ScoreReason(feature="registered_days", label="Registered 2 days ago", contribution=1.25),
            ScoreReason(feature="tld_kind", label="Common TLD", contribution=-0.75),
        ),
        model_version="risk-model-v1",
        scored_at=LATER,
    ),
]
REGULATOR_WARNINGS = [
    RegulatorWarning(
        regulator="Example Securities Commission",
        kind=RegulatorWarningKind.INVESTOR_WARNING,
        title="Example Capital Ltd. is not registered",
        published_on=date(2026, 12, 7),
        url=Url.parse("https://securities.example.com/warnings/example-capital"),
    ),
    RegulatorWarning(
        regulator="Commission des valeurs exemple",
        kind=RegulatorWarningKind.INVESTOR_ALERT,
        title="Mise en garde : plateforme « Exemple Trade »",
        published_on=date(2026, 12, 8),
        url=Url.parse("https://valeurs.example.com/alertes/2026/exemple-trade"),
        named_domain_names=frozenset({PUNYCODE_NAME, DomainName("exampletrade.test")}),
    ),
]
JOB_RUNS = [
    JobRun(
        job_name="CollectFeedsJob",
        state=JobState.RUNNING,
        started_at=SEEN_AT,
        finished_at=None,
        item_count=None,
        message=None,
    ),
    JobRun(
        job_name="CollectFeedsJob",
        state=JobState.FAILED,
        started_at=LATER,
        finished_at=LATER + timedelta(seconds=42),
        item_count=0,
        message="Feed unavailable: 503 — réessayer",
    ),
]
SOURCE_FETCHES = [
    SourceFetch(
        source_id="phishunt",
        state=SourceState.OK,
        fetched_at=SEEN_AT,
        item_count=1234,
        skipped_line_count=0,
        message=None,
    ),
    SourceFetch(
        source_id="openphish",
        state=SourceState.SKIPPED,
        fetched_at=LATER,
        item_count=0,
        skipped_line_count=3,
        message="Not modified",
    ),
]
STREAM_MINUTES = [
    CertificateStreamMinute(
        minute_start=datetime(2026, 12, 8, 14, 30, tzinfo=UTC),
        certificate_count=0,
        candidate_certificate_count=0,
    ),
    CertificateStreamMinute(
        minute_start=datetime(2026, 12, 8, 14, 31, tzinfo=UTC),
        certificate_count=18_250,
        candidate_certificate_count=3,
    ),
]
CANDIDATES = [
    Candidate(
        domain_name=ASCII_NAME,
        lookalike_match=LookalikeMatch(
            domain_name=ASCII_NAME,
            brand_id=BrandId("example-bank"),
            match_kind=MatchKind.COMBO,
            matched_text="examplebank",
            similarity_ratio=1.0,
        ),
        first_seen_at=SEEN_AT,
        last_seen_at=SEEN_AT,
        sources=frozenset({SightingSource.CERTIFICATE_STREAM}),
        sighting_count=1,
    ),
    Candidate(
        domain_name=PUNYCODE_NAME,
        lookalike_match=LookalikeMatch(
            domain_name=PUNYCODE_NAME,
            brand_id=BrandId("example-bank"),
            match_kind=MatchKind.HOMOGLYPH,
            matched_text="exämple-bank",
            similarity_ratio=0.91,
        ),
        first_seen_at=SEEN_AT - timedelta(days=3),
        last_seen_at=LATER,
        sources=frozenset({SightingSource.OPENPHISH, SightingSource.CERTIFICATE_STREAM}),
        sighting_count=12,
    ),
]
VISUAL_BRAND_CHECKS = [
    VisualBrandCheck(
        capture_id=parse_capture_id("0123456789abcdef"),
        candidate_id=CANDIDATE_ID,
        checked_at=SEEN_AT,
        matcher_version="clip-b32-0a1b2c3d4e5f",
        closeness=VisualCloseness(
            brands=(
                BrandCloseness(
                    brand_id=BrandId("example-bank"), reference_source="urlscan:a", similarity_ratio=0.61
                ),
            ),
            unbranded_similarity_ratio=None,
            unbranded_source=None,
            thresholds=EXAMPLE_THRESHOLDS,
        ),
    ),
    VisualBrandCheck(
        capture_id=parse_capture_id("fedcba9876543210"),
        candidate_id=candidate_id_for(PUNYCODE_NAME),
        checked_at=LATER,
        matcher_version="clip-b32-0a1b2c3d4e5f",
        closeness=closeness_at(0.8123, default_page_similarity_ratio=0.64),
        resemblance_map=ResemblanceMap(
            brand_id=BrandId("example-bank"),
            reference_source=OWN_PAGE_SOURCE,
            column_count=3,
            row_count=2,
            similarity_drops=(0.093, 0.0412, -0.0051, 0.0, 0.012, 0.25),
        ),
    ),
]

FIXED_CASES = [
    pytest.param(SightingCodec(), SIGHTINGS, id="sighting"),
    pytest.param(ReportedUrlCodec(), REPORTED_URLS, id="reported-url"),
    pytest.param(CertificateCodec(), CERTIFICATES, id="certificate"),
    pytest.param(RegistrationRecordCodec(), REGISTRATION_RECORDS, id="registration-record"),
    pytest.param(HostingRecordCodec(), HOSTING_RECORDS, id="hosting-record"),
    pytest.param(PageRecordCodec(), PAGE_RECORDS, id="page-record"),
    pytest.param(PageCodeRecordCodec(), PAGE_CODE_RECORDS, id="page-code-record"),
    pytest.param(PageVisitRecordCodec(), PAGE_VISIT_RECORDS, id="page-visit-record"),
    pytest.param(RiskScoreCodec(), RISK_SCORES, id="risk-score"),
    pytest.param(RegulatorWarningCodec(), REGULATOR_WARNINGS, id="regulator-warning"),
    pytest.param(JobRunCodec(), JOB_RUNS, id="job-run"),
    pytest.param(SourceFetchCodec(), SOURCE_FETCHES, id="source-fetch"),
    pytest.param(CertificateStreamMinuteCodec(), STREAM_MINUTES, id="certificate-stream-minute"),
    pytest.param(CandidateCodec(), CANDIDATES, id="candidate"),
    pytest.param(VisualBrandCheckCodec(), VISUAL_BRAND_CHECKS, id="visual-brand-check"),
]

STRATEGY_CASES = [
    pytest.param(SightingCodec(), record_strategies.SIGHTINGS, id="sighting"),
    pytest.param(ReportedUrlCodec(), record_strategies.REPORTED_URLS, id="reported-url"),
    pytest.param(CertificateCodec(), record_strategies.CERTIFICATES, id="certificate"),
    pytest.param(RegistrationRecordCodec(), record_strategies.REGISTRATION_RECORDS, id="registration-record"),
    pytest.param(HostingRecordCodec(), record_strategies.HOSTING_RECORDS, id="hosting-record"),
    pytest.param(PageRecordCodec(), record_strategies.PAGE_RECORDS, id="page-record"),
    pytest.param(PageCodeRecordCodec(), record_strategies.PAGE_CODE_RECORDS, id="page-code-record"),
    pytest.param(PageVisitRecordCodec(), record_strategies.PAGE_VISIT_RECORDS, id="page-visit-record"),
    pytest.param(RiskScoreCodec(), record_strategies.RISK_SCORES, id="risk-score"),
    pytest.param(RegulatorWarningCodec(), record_strategies.REGULATOR_WARNINGS, id="regulator-warning"),
    pytest.param(JobRunCodec(), record_strategies.job_runs(), id="job-run"),
    pytest.param(SourceFetchCodec(), record_strategies.SOURCE_FETCHES, id="source-fetch"),
    pytest.param(
        CertificateStreamMinuteCodec(),
        record_strategies.certificate_stream_minutes(),
        id="certificate-stream-minute",
    ),
    pytest.param(CandidateCodec(), record_strategies.candidates(), id="candidate"),
    pytest.param(VisualBrandCheckCodec(), record_strategies.VISUAL_BRAND_CHECKS, id="visual-brand-check"),
]


@pytest.mark.parametrize(("codec", "records"), FIXED_CASES)
def test_records_round_trip_through_parquet_and_duckdb(
    codec: RecordCodec[object], records: list[object], tmp_path: Path
) -> None:
    store = ParquetRecordStore(codec, data_folder=tmp_path, clock=FakeClock())
    store.save(records)

    found = store.find_all()

    assert Counter(found) == Counter(records)
    assert [codec.time_of(record) for record in found] == sorted(codec.time_of(record) for record in records)
    assert store.skipped_row_count == 0


@pytest.mark.parametrize(("codec", "strategy"), STRATEGY_CASES)
@settings(max_examples=10, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(data=st.data())
def test_any_valid_records_round_trip(
    codec: RecordCodec[object], strategy: st.SearchStrategy[object], data: st.DataObject, tmp_path: Path
) -> None:
    records = data.draw(st.lists(strategy, min_size=1, max_size=5))
    store = ParquetRecordStore(codec, data_folder=Path(tempfile.mkdtemp(dir=tmp_path)), clock=FakeClock())
    store.save(records)

    assert Counter(store.find_all()) == Counter(records)


@pytest.mark.parametrize(("codec", "records"), FIXED_CASES)
def test_rows_hold_exactly_the_schema_columns_and_the_record_time(
    codec: RecordCodec[object], records: list[object]
) -> None:
    definition = codec.table_definition
    for record in records:
        row = codec.encode(record)
        time_value = row[definition.time_column]

        assert list(row) == definition.column_names
        if isinstance(time_value, datetime):
            assert time_value == codec.time_of(record)
        else:
            assert isinstance(time_value, date)
            assert codec.time_of(record) == datetime(
                time_value.year, time_value.month, time_value.day, tzinfo=UTC
            )


def test_read_times_use_the_standard_utc_zone(tmp_path: Path) -> None:
    store = ParquetRecordStore(SightingCodec(), data_folder=tmp_path, clock=FakeClock())
    store.save(SIGHTINGS)

    assert all(sighting.seen_at.tzinfo is UTC for sighting in store.find_all())


def test_domain_names_are_stored_as_ascii_text() -> None:
    row = SightingCodec().encode(SIGHTINGS[1])

    assert row["domain_name"] == "xn--exmple-bank-m8a.test"
    assert row["url"] == "https://xn--exmple-bank-m8a.test:8443/connexion/é?next=/compte&x=1"


def test_regulator_warnings_count_their_date_from_midnight_utc() -> None:
    assert RegulatorWarningCodec().time_of(REGULATOR_WARNINGS[0]) == datetime(2026, 12, 7, tzinfo=UTC)


INVALID_ROW_CASES = [
    pytest.param(SightingCodec(), SIGHTINGS[0], {"domain_name": "Not A Domain"}, id="domain-name"),
    pytest.param(SightingCodec(), SIGHTINGS[0], {"source": "carrier_pigeon"}, id="unknown-enum-value"),
    pytest.param(
        SightingCodec(),
        SIGHTINGS[0],
        {"seen_at": datetime(2026, 12, 8, 14, 30)},  # noqa: DTZ001
        id="naive-time",
    ),
    pytest.param(SightingCodec(), SIGHTINGS[0], {"seen_at": "2026-12-08T14:30:00Z"}, id="time-as-text"),
    pytest.param(SightingCodec(), SIGHTINGS[0], {"url": "ftp://files.example.com/"}, id="url-scheme"),
    pytest.param(SightingCodec(), SIGHTINGS[0], {"extra_column": "x"}, id="unknown-column"),
    pytest.param(
        ReportedUrlCodec(), REPORTED_URLS[0], {"source": "certificate_stream"}, id="reported-url-from-stream"
    ),
    pytest.param(CertificateCodec(), CERTIFICATES[0], {"domain_names": []}, id="certificate-without-names"),
    pytest.param(CertificateCodec(), CERTIFICATES[0], {"fingerprint": "XYZ"}, id="certificate-fingerprint"),
    pytest.param(
        RegistrationRecordCodec(), REGISTRATION_RECORDS[0], {"registrar_name": "   "}, id="blank-registrar"
    ),
    pytest.param(HostingRecordCodec(), HOSTING_RECORDS[0], {"ip": "999.0.0.1"}, id="hosting-ip"),
    pytest.param(HostingRecordCodec(), HOSTING_RECORDS[0], {"candidate_id": "XYZ"}, id="candidate-id-format"),
    pytest.param(
        PageRecordCodec(),
        PAGE_RECORDS[2],
        {"urlscan_result_url": "https://elsewhere.example.com/result/1/"},
        id="urlscan-url-elsewhere",
    ),
    pytest.param(PageRecordCodec(), PAGE_RECORDS[1], {"capture_id": "not-hex"}, id="capture-id"),
    pytest.param(
        PageCodeRecordCodec(), PAGE_CODE_RECORDS[0], {"signs": ["mines_coins"]}, id="page-code-sign"
    ),
    pytest.param(PageCodeRecordCodec(), PAGE_CODE_RECORDS[0], {"capture_id": None}, id="page-code-capture"),
    pytest.param(
        PageVisitRecordCodec(),
        PAGE_VISIT_RECORDS[0],
        {"site_builders": ["dreamweaver"]},
        id="page-visit-builder",
    ),
    pytest.param(
        PageVisitRecordCodec(),
        PAGE_VISIT_RECORDS[0],
        {"redirect_steps": [{"domain_name": "www.example.com", "method": "page", "http_status": 301}]},
        id="page-visit-step-status",
    ),
    pytest.param(RiskScoreCodec(), RISK_SCORES[0], {"level": "extreme"}, id="risk-level"),
    pytest.param(RiskScoreCodec(), RISK_SCORES[0], {"value": 1.5}, id="risk-value"),
    pytest.param(
        RegulatorWarningCodec(), REGULATOR_WARNINGS[0], {"published_on": "2026-12-07"}, id="date-as-text"
    ),
    pytest.param(JobRunCodec(), JOB_RUNS[0], {"state": "sleeping"}, id="job-state"),
    pytest.param(SourceFetchCodec(), SOURCE_FETCHES[0], {"item_count": -1}, id="negative-count"),
    pytest.param(
        CertificateStreamMinuteCodec(),
        STREAM_MINUTES[0],
        {"minute_start": SEEN_AT},
        id="minute-not-on-minute",
    ),
    pytest.param(
        CandidateCodec(), CANDIDATES[0], {"candidate_id": "000000000000"}, id="candidate-id-mismatch"
    ),
    pytest.param(
        VisualBrandCheckCodec(), VISUAL_BRAND_CHECKS[0], {"matcher_version": "CLIP B32"}, id="matcher-version"
    ),
    pytest.param(
        VisualBrandCheckCodec(),
        VISUAL_BRAND_CHECKS[0],
        {
            "closeness": {
                "brands": [
                    {"brand_id": "example-bank", "reference_source": "urlscan:a", "similarity_ratio": 1.2}
                ],
                "unbranded_similarity_ratio": None,
                "unbranded_source": None,
                "thresholds": {
                    "min_similarity": 0.75,
                    "min_margin_over_unbranded": 0.15,
                    "min_margin_over_next_brand": 0.08,
                },
            }
        },
        id="visual-similarity-above-one",
    ),
    pytest.param(
        VisualBrandCheckCodec(),
        VISUAL_BRAND_CHECKS[1],
        {
            "resemblance_map": {
                "brand_id": "maple-trust",
                "reference_source": OWN_PAGE_SOURCE,
                "column_count": 1,
                "row_count": 1,
                "similarity_drops": [0.1],
            }
        },
        id="map-of-another-brand",
    ),
]


@pytest.mark.parametrize(("codec", "record", "changes"), INVALID_ROW_CASES)
def test_decode_rejects_rows_that_break_a_rule(
    codec: RecordCodec[object], record: object, changes: dict[str, object]
) -> None:
    row = {**codec.encode(record), **changes}

    with pytest.raises((InvalidValueError, ValueError)):
        codec.decode(row)


def test_decode_rejects_a_row_with_a_missing_column() -> None:
    row = dict(SightingCodec().encode(SIGHTINGS[0]))
    del row["source"]

    with pytest.raises(ValueError, match="source"):
        SightingCodec().decode(row)
