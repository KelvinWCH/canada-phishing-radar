import functools
import io
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from typing import Final, override

from PIL import Image

from phishing_radar.assessments.models.assessment import (
    Assessment,
    AssessmentOutcome,
    AssessmentReason,
    AssessmentReasonKind,
)
from phishing_radar.brands.models.brand import Brand, BrandCategory, BrandId
from phishing_radar.campaigns.interfaces.graph_layout import GraphLayout, NodePosition
from phishing_radar.campaigns.models.campaign import Campaign, CampaignId, SharedSignal, SignalKind
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.job_run import JobRun, JobState, SourceFetch, SourceState
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import (
    CaptureId,
    Evidence,
    HostingRecord,
    PageCodeRecord,
    PageRecord,
    RegistrationRecord,
    VisualBrandMatch,
)
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning, RegulatorWarningKind
from phishing_radar.scoring.models.risk_score import RiskScore, RiskThresholds, ScoreReason
from phishing_radar.site import contract
from phishing_radar.site.demo_model_insights import build_demo_model_insights
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.vpn.models.preflight_report import PreflightCheck, PreflightReport
from tests.fakes.fake_candidate_assessor import FakeCandidateAssessor
from tests.fakes.fake_risk_model import FAKE_MODEL_VERSION

NOW: Final = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
TODAY: Final = NOW.date()
THRESHOLDS: Final = RiskThresholds(high=0.85, medium=0.6)
MODEL_VERSION: Final = "risk-model-v1"
PIPELINE_VERSION: Final = "0.1.0"

MAPLE: Final = Brand(
    id=BrandId("maple-ridge-bank"),
    display_name="Maple Ridge Bank",
    category=BrandCategory.BANK,
    official_domain_names=frozenset({DomainName("mapleridgebank.test"), DomainName("mapleridge.example")}),
    keywords=frozenset({"mapleridgebank"}),
)
POLAR: Final = Brand(
    id=BrandId("polarpay"),
    display_name="PolarPay",
    category=BrandCategory.PAYMENTS,
    official_domain_names=frozenset({DomainName("polarpay.test")}),
    keywords=frozenset({"polarpay"}),
)
AURORA: Final = Brand(
    id=BrandId("aurora-invest"),
    display_name="Aurora Invest",
    category=BrandCategory.INVESTING,
    official_domain_names=frozenset({DomainName("aurorainvest.test")}),
    keywords=frozenset({"aurorainvest"}),
)

COMBO_NAME: Final = DomainName("mapleridgebank-login.test")
HOMOGLYPH_NAME: Final = DomainName.parse("m\N{CYRILLIC SMALL LETTER A}pleridgebank.test")
FEED_NAME: Final = DomainName("polarpay-verify.example.com")
SUBDOMAIN_NAME: Final = DomainName("aurorainvest.secure-portal.test")
TYPO_NAME: Final = DomainName("rnapleridgebank.test")
UNSCORED_NAME: Final = DomainName("mapleridge-bank1.test")
UNKNOWN_BRAND_NAME: Final = DomainName("ghostbank-login.test")


def make_candidate(  # noqa: PLR0913
    domain_name: DomainName,
    brand: Brand | BrandId,
    match_kind: MatchKind,
    *,
    first_seen_at: datetime,
    last_seen_at: datetime,
    sources: frozenset[SightingSource],
    sighting_count: int = 1,
) -> Candidate:
    """A candidate whose matched text is the brand's first keyword (or ``ghostbank``)."""
    brand_id = brand.id if isinstance(brand, Brand) else brand
    matched_text = sorted(brand.keywords)[0] if isinstance(brand, Brand) else "ghostbank"
    return Candidate(
        domain_name=domain_name,
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=brand_id,
            match_kind=match_kind,
            matched_text=matched_text,
            similarity_ratio=0.9,
        ),
        first_seen_at=first_seen_at,
        last_seen_at=last_seen_at,
        sources=sources,
        sighting_count=sighting_count,
    )


COMBO: Final = make_candidate(
    COMBO_NAME,
    MAPLE,
    MatchKind.COMBO,
    first_seen_at=NOW - timedelta(hours=2),
    last_seen_at=NOW - timedelta(hours=1),
    sources=frozenset({SightingSource.PHISHUNT, SightingSource.CERTIFICATE_STREAM}),
    sighting_count=5,
)
HOMOGLYPH: Final = make_candidate(
    HOMOGLYPH_NAME,
    MAPLE,
    MatchKind.HOMOGLYPH,
    first_seen_at=NOW - timedelta(days=3),
    last_seen_at=NOW - timedelta(days=1),
    sources=frozenset({SightingSource.CERTIFICATE_STREAM}),
    sighting_count=3,
)
FEED: Final = make_candidate(
    FEED_NAME,
    POLAR,
    MatchKind.COMBO,
    first_seen_at=NOW - timedelta(days=10),
    last_seen_at=NOW - timedelta(days=2),
    sources=frozenset({SightingSource.PHISHTANK, SightingSource.OPENPHISH}),
    sighting_count=2,
)
SUBDOMAIN: Final = make_candidate(
    SUBDOMAIN_NAME,
    AURORA,
    MatchKind.BRAND_IN_SUBDOMAIN,
    first_seen_at=NOW - timedelta(days=40),
    last_seen_at=NOW - timedelta(days=5),
    sources=frozenset({SightingSource.PHISHING_DATABASE}),
    sighting_count=2,
)
TYPO: Final = make_candidate(
    TYPO_NAME,
    MAPLE,
    MatchKind.TYPO,
    first_seen_at=NOW - timedelta(hours=20),
    last_seen_at=NOW - timedelta(hours=20),
    sources=frozenset({SightingSource.CERTIFICATE_STREAM}),
)
UNSCORED: Final = make_candidate(
    UNSCORED_NAME,
    MAPLE,
    MatchKind.INSERTION,
    first_seen_at=NOW - timedelta(hours=3),
    last_seen_at=NOW - timedelta(hours=3),
    sources=frozenset({SightingSource.CERTIFICATE_STREAM}),
)
UNKNOWN_BRAND: Final = make_candidate(
    UNKNOWN_BRAND_NAME,
    BrandId("ghost-bank"),
    MatchKind.COMBO,
    first_seen_at=NOW - timedelta(hours=4),
    last_seen_at=NOW - timedelta(hours=4),
    sources=frozenset({SightingSource.OPENPHISH}),
)

COMBO_ID: Final = COMBO.candidate_id
HOMOGLYPH_ID: Final = HOMOGLYPH.candidate_id
FEED_ID: Final = FEED.candidate_id
SUBDOMAIN_ID: Final = SUBDOMAIN.candidate_id
TYPO_ID: Final = TYPO.candidate_id
UNSCORED_ID: Final = UNSCORED.candidate_id
UNKNOWN_BRAND_ID: Final = UNKNOWN_BRAND.candidate_id

COMBO_REASONS: Final = (
    ScoreReason(feature="hyphen_count", label="Many hyphens", contribution=-0.1),
    ScoreReason(feature="brand_with_phishing_word", label="Brand word + 'login'", contribution=0.9),
    ScoreReason(feature="digit_count", label="Digits in name", contribution=0.05),
    ScoreReason(feature="domain_age_days", label="Registered 2 days ago", contribution=0.41234567),
    ScoreReason(feature="name_entropy", label="Random-looking name", contribution=-0.5),
    ScoreReason(feature="has_login_form", label="Login form on page", contribution=0.3),
    ScoreReason(feature="reported_by_feed", label="Listed by a feed", contribution=0.2),
)


def make_risk_score(
    candidate_id: CandidateId, value: float, reasons: tuple[ScoreReason, ...] = ()
) -> RiskScore:
    """A score from ``MODEL_VERSION``, scored five minutes before the snapshot."""
    return RiskScore(
        candidate_id=candidate_id,
        value=value,
        level=THRESHOLDS.level_for(value),
        reasons=reasons,
        model_version=MODEL_VERSION,
        scored_at=NOW - timedelta(minutes=5),
    )


RISK_SCORE_BY_CANDIDATE_ID: Final = {
    COMBO_ID: make_risk_score(COMBO_ID, 0.93, COMBO_REASONS),
    HOMOGLYPH_ID: make_risk_score(HOMOGLYPH_ID, 0.88),
    FEED_ID: make_risk_score(FEED_ID, 0.72),
    SUBDOMAIN_ID: make_risk_score(SUBDOMAIN_ID, 0.31),
    TYPO_ID: make_risk_score(TYPO_ID, 0.61),
    UNKNOWN_BRAND_ID: make_risk_score(UNKNOWN_BRAND_ID, 0.95),
}

COMBO_CAPTURE_ID: Final = CaptureId("00000000000000a1")
HOMOGLYPH_CAPTURE_ID: Final = CaptureId("00000000000000b2")
COMBO_URLSCAN_RESULT: Final = "https://urlscan.io/result/00000000-0000-4000-8000-000000000001/"
COMBO_HOSTING_IP: Final = IPv4Address("192.0.2.10")

COMBO_NEWER_CERTIFICATE: Final = Certificate(
    fingerprint="a" * 40,
    domain_names=frozenset({COMBO_NAME, DomainName("www.mapleridgebank-login.test")}),
    issuer_name="Example CA",
    not_before=NOW - timedelta(hours=3),
    not_after=NOW + timedelta(days=90),
    seen_at=NOW - timedelta(hours=2),
)
COMBO_OLDER_CERTIFICATE: Final = Certificate(
    fingerprint="b" * 40,
    domain_names=frozenset({COMBO_NAME}),
    issuer_name="Old CA",
    not_before=NOW - timedelta(days=2),
    not_after=None,
    seen_at=NOW - timedelta(hours=2, minutes=30),
)
HOMOGLYPH_CERTIFICATE: Final = Certificate(
    fingerprint="c" * 64,
    domain_names=frozenset({HOMOGLYPH_NAME}),
    issuer_name="Demo Trust Services",
    not_before=NOW - timedelta(days=3, hours=1),
    not_after=None,
    seen_at=NOW - timedelta(days=3),
)

EVIDENCE_BY_CANDIDATE_ID: Final = {
    COMBO_ID: Evidence(
        candidate_id=COMBO_ID,
        registration=RegistrationRecord(
            domain_name=COMBO_NAME,
            registered_on=TODAY - timedelta(days=2),
            registrar_name="Example Registrar Inc.",
            checked_at=NOW - timedelta(hours=1),
        ),
        hosting=HostingRecord(
            candidate_id=COMBO_ID,
            ip=COMBO_HOSTING_IP,
            asn=64500,
            asn_name="Example Hosting",
            country_code="CA",
            checked_at=NOW - timedelta(hours=1),
        ),
        page=PageRecord(
            candidate_id=COMBO_ID,
            captured_at=NOW - timedelta(minutes=30),
            title="Sign in | mapleridgebank-login.test",
            final_url=Url.parse("https://mapleridgebank-login.test/signin"),
            has_login_form=True,
            form_action_domain_names=frozenset({COMBO_NAME, DomainName("secure.mapleridgebank.test")}),
            capture_id=COMBO_CAPTURE_ID,
            urlscan_result_url=Url.parse(COMBO_URLSCAN_RESULT),
            visual_brand_match=VisualBrandMatch(brand_id=MAPLE.id, similarity_ratio=0.912345),
        ),
        page_code=PageCodeRecord(
            candidate_id=COMBO_ID,
            capture_id=COMBO_CAPTURE_ID,
            captured_at=NOW - timedelta(minutes=30),
            signs=frozenset({PageCodeSign.BLOCKS_RIGHT_CLICK, PageCodeSign.SENDS_TO_CHAT_APP}),
            loaded_from_domain_names=frozenset(
                {COMBO_NAME, DomainName("www.mapleridgebank.test"), DomainName("cdn.example.net")}
            ),
        ),
    ),
    HOMOGLYPH_ID: Evidence(
        candidate_id=HOMOGLYPH_ID,
        page=PageRecord(
            candidate_id=HOMOGLYPH_ID,
            captured_at=NOW - timedelta(hours=2),
            title=None,
            final_url=None,
            has_login_form=None,
            capture_id=HOMOGLYPH_CAPTURE_ID,
        ),
        certificate=HOMOGLYPH_CERTIFICATE,
    ),
    FEED_ID: Evidence(
        candidate_id=FEED_ID,
        page=PageRecord(
            candidate_id=FEED_ID,
            captured_at=NOW - timedelta(days=1),
            title="PolarPay - Verify",
            final_url=Url.parse("https://www.polarpay.test/account?from=verify"),
            has_login_form=False,
            urlscan_result_url=Url.parse("http://urlscan.io/result/00000000-0000-4000-8000-000000000003/"),
        ),
    ),
}

COMBO_URL: Final = Url.parse("https://mapleridgebank-login.test/")
FEED_LOGIN_URL: Final = Url.parse("https://polarpay-verify.example.com/login")
FEED_VERIFY_URL: Final = Url.parse("http://polarpay-verify.example.com/verify?id=1")
IP_HOST_URL: Final = Url.parse("http://198.51.100.20/phish")

REPORTED_URLS: Final = (
    ReportedUrl(url=COMBO_URL, source=SightingSource.PHISHUNT, seen_at=NOW - timedelta(hours=1)),
    ReportedUrl(url=FEED_LOGIN_URL, source=SightingSource.OPENPHISH, seen_at=NOW - timedelta(days=2)),
    ReportedUrl(
        url=FEED_LOGIN_URL,
        source=SightingSource.PHISHTANK,
        seen_at=NOW - timedelta(days=2) + timedelta(hours=1),
    ),
    ReportedUrl(url=FEED_VERIFY_URL, source=SightingSource.OPENPHISH, seen_at=NOW - timedelta(days=10)),
    ReportedUrl(url=IP_HOST_URL, source=SightingSource.PHISHUNT, seen_at=NOW - timedelta(hours=3)),
)

SIGHTINGS: Final = (
    Sighting(
        domain_name=COMBO_NAME, source=SightingSource.CERTIFICATE_STREAM, seen_at=NOW - timedelta(hours=2)
    ),
    Sighting(
        domain_name=COMBO_NAME,
        source=SightingSource.PHISHUNT,
        seen_at=NOW - timedelta(hours=1),
        url=COMBO_URL,
    ),
    Sighting(
        domain_name=HOMOGLYPH_NAME, source=SightingSource.CERTIFICATE_STREAM, seen_at=NOW - timedelta(days=3)
    ),
    Sighting(
        domain_name=HOMOGLYPH_NAME, source=SightingSource.CERTIFICATE_STREAM, seen_at=NOW - timedelta(days=1)
    ),
    Sighting(
        domain_name=HOMOGLYPH_NAME,
        source=SightingSource.CERTIFICATE_STREAM,
        seen_at=NOW - timedelta(days=1, hours=1),
    ),
    Sighting(
        domain_name=FEED_NAME,
        source=SightingSource.OPENPHISH,
        seen_at=NOW - timedelta(days=10),
        url=FEED_VERIFY_URL,
    ),
    Sighting(
        domain_name=FEED_NAME,
        source=SightingSource.PHISHTANK,
        seen_at=NOW - timedelta(days=2),
        url=FEED_LOGIN_URL,
    ),
    Sighting(
        domain_name=SUBDOMAIN_NAME, source=SightingSource.PHISHING_DATABASE, seen_at=NOW - timedelta(days=5)
    ),
    Sighting(
        domain_name=SUBDOMAIN_NAME, source=SightingSource.PHISHING_DATABASE, seen_at=NOW - timedelta(days=35)
    ),
    Sighting(
        domain_name=TYPO_NAME, source=SightingSource.CERTIFICATE_STREAM, seen_at=NOW - timedelta(hours=20)
    ),
)

MAPLE_CAMPAIGN_ID: Final = CampaignId("cmp-maple")
SHARED_TITLE: Final = "mapleridgebank-login.test | sign in"
MAPLE_CAMPAIGN: Final = Campaign(
    campaign_id=MAPLE_CAMPAIGN_ID,
    candidate_ids=frozenset({COMBO_ID, HOMOGLYPH_ID, UNSCORED_ID}),
    shared_signals=(
        SharedSignal(
            kind=SignalKind.PAGE_TITLE,
            value=SHARED_TITLE,
            candidate_ids=frozenset({COMBO_ID, HOMOGLYPH_ID, UNSCORED_ID}),
        ),
        SharedSignal(
            kind=SignalKind.IP, value=str(COMBO_HOSTING_IP), candidate_ids=frozenset({COMBO_ID, HOMOGLYPH_ID})
        ),
        SharedSignal(
            kind=SignalKind.ASN_DAY,
            value="AS64500 · 2026-12-07",
            candidate_ids=frozenset({COMBO_ID, UNSCORED_ID}),
        ),
    ),
)

POLAR_CAMPAIGN: Final = Campaign(
    campaign_id=CampaignId("cmp-polar"),
    candidate_ids=frozenset({FEED_ID, UNKNOWN_BRAND_ID}),
    shared_signals=(
        SharedSignal(
            kind=SignalKind.REGISTRAR_PATTERN,
            value="example registrar inc. · polarpay · combo · .com",
            candidate_ids=frozenset({FEED_ID, UNKNOWN_BRAND_ID}),
        ),
    ),
)

RECENT_WARNING: Final = RegulatorWarning(
    regulator="OSC",
    kind=RegulatorWarningKind.INVESTOR_WARNING,
    title="Maple Ridge Bank imitator at mapleridgebank-login.test",
    published_on=TODAY - timedelta(days=1),
    url=Url.parse("https://regulator.example/warnings/example-one"),
    named_domain_names=frozenset({COMBO_NAME}),
)
OLDER_WARNING: Final = RegulatorWarning(
    regulator="OSC",
    kind=RegulatorWarningKind.INVESTOR_ALERT,
    title="Unregistered trading platform",
    published_on=TODAY - timedelta(days=20),
    url=Url.parse("https://regulator.example/alerts/example-two"),
    named_domain_names=frozenset({DomainName("www.polarpay-verify.example.com")}),
)

JOB_RUNS: Final = (
    JobRun(
        job_name="score-candidates",
        state=JobState.RUNNING,
        started_at=NOW - timedelta(minutes=1),
        finished_at=None,
        item_count=None,
        message=None,
    ),
    JobRun(
        job_name="collect-feeds",
        state=JobState.OK,
        started_at=NOW - timedelta(hours=2),
        finished_at=NOW - timedelta(hours=2) + timedelta(seconds=12),
        item_count=812,
        message=None,
    ),
    JobRun(
        job_name="collect-feeds",
        state=JobState.FAILED,
        started_at=NOW - timedelta(minutes=30),
        finished_at=NOW - timedelta(minutes=30) + timedelta(seconds=2.5),
        item_count=0,
        message="Fetch failed for https://polarpay-verify.example.com/login",
    ),
)

SOURCE_FETCHES: Final = (
    SourceFetch(
        source_id="phishunt",
        state=SourceState.OK,
        fetched_at=NOW - timedelta(minutes=50),
        item_count=790,
        skipped_line_count=0,
        message=None,
    ),
    SourceFetch(
        source_id="phishunt",
        state=SourceState.OK,
        fetched_at=NOW - timedelta(minutes=20),
        item_count=812,
        skipped_line_count=1,
        message=None,
    ),
    SourceFetch(
        source_id="openphish",
        state=SourceState.FAILED,
        fetched_at=NOW - timedelta(minutes=25),
        item_count=0,
        skipped_line_count=0,
        message="HTTP 503",
    ),
    SourceFetch(
        source_id="mystery_feed",
        state=SourceState.OK,
        fetched_at=NOW - timedelta(minutes=5),
        item_count=3,
        skipped_line_count=0,
        message=None,
    ),
)

VPN_REPORT: Final = PreflightReport(
    checked_at=NOW - timedelta(minutes=12),
    checks=(
        PreflightCheck(name="Tunnel up", passed=True, detail="wg0 is up"),
        PreflightCheck(name="Mullvad exit", passed=True, detail="Montreal, Canada"),
    ),
    exit_city="Montreal",
    exit_country="Canada",
)
SANDBOX_REPORT: Final = PreflightReport(
    checked_at=NOW - timedelta(minutes=15),
    checks=(
        PreflightCheck(name="Kill switch", passed=True, detail=None),
        PreflightCheck(name="LAN blocked", passed=False, detail="1 of 5 addresses reachable"),
    ),
)

STREAM_MINUTES: Final = (
    *(
        CertificateStreamMinute(
            minute_start=NOW - timedelta(minutes=offset),
            certificate_count=1000,
            candidate_certificate_count=1,
        )
        for offset in range(2, 11)
    ),
    CertificateStreamMinute(
        minute_start=NOW - timedelta(minutes=1), certificate_count=2000, candidate_certificate_count=0
    ),
    CertificateStreamMinute(minute_start=NOW, certificate_count=30, candidate_certificate_count=0),
    CertificateStreamMinute(
        minute_start=NOW - timedelta(hours=19), certificate_count=500, candidate_certificate_count=0
    ),
)

_MODEL_METRICS: Final = contract.ModelMetrics(
    pr_auc=0.95, roc_auc=0.98, precision_at_100=0.99, recall_at_precision_90=0.9, brier=0.04
)
MODEL_FILE: Final = contract.ModelFile(
    model_version=MODEL_VERSION,
    trained_at=NOW - timedelta(hours=6),
    description="A fictional model for tests.",
    tree_count=50,
    training_rows=1000,
    positive_rows=300,
    feature_count=12,
    training_parameters=contract.TrainingParameters(
        seed=7,
        tranco_row_limit=500,
        num_threads=1,
        boosting_rounds=50,
        num_leaves=7,
        learning_rate=0.1,
        min_data_in_leaf=5,
        feature_fraction=0.9,
        bagging_fraction=0.8,
        lambda_l2=1.0,
        top_level_domain_min_count=1,
        max_top_level_domains=10,
        validation_share=0.2,
        test_share=0.2,
    ),
    metrics=_MODEL_METRICS,
    validation_metrics=_MODEL_METRICS,
    uncalibrated_metrics=_MODEL_METRICS.model_copy(update={"brier": 0.05}),
    baselines=[
        contract.BaselineMetrics(
            name="Rules only",
            metrics=contract.ModelMetrics(
                pr_auc=0.7, roc_auc=0.8, precision_at_100=0.9, recall_at_precision_90=0.4, brier=0.12
            ),
        )
    ],
    thresholds=contract.Thresholds(high=THRESHOLDS.high, medium=THRESHOLDS.medium),
    threshold_checks=[
        contract.ThresholdCheck(
            level="high",
            threshold=THRESHOLDS.high,
            target_precision=0.9,
            validation_precision=0.9,
            validation_recall=0.6,
            test_precision=0.9,
            test_recall=0.6,
            test_confusion_counts=contract.ConfusionCounts(
                true_positives=36, false_positives=4, false_negatives=24, true_negatives=136
            ),
        )
    ],
    pr_curve=[contract.PrPoint(recall=0.5, precision=0.97)],
    calibration=[contract.CalibrationPoint(predicted=0.5, observed=0.48, count=100)],
    feature_importance=[
        contract.FeatureImportance(
            feature="brand_with_phishing_word", label="Brand word + 'login'", mean_abs_contribution=0.7
        )
    ],
    data_sources=[contract.DataSourceRows(name="Fictional names", license="Synthetic", rows=1000)],
    source_row_counts=[
        contract.SourceRowCounts(
            source="fictional_names",
            license="Synthetic",
            rows_read=1010,
            ip_hosts_skipped=4,
            unparseable_rows_skipped=1,
            public_suffix_names_skipped=1,
            official_domain_names_dropped=1,
            conflicting_rows_dropped=2,
            duplicate_rows_dropped=1,
            phishing_rows_kept=300,
            legitimate_rows_kept=700,
        )
    ],
    conflicting_registrable_domain_names=1,
    host_mismatch_count=0,
    split_row_counts=[
        contract.SplitRowCounts(split="train", rows=600, phishing_rows=180),
        contract.SplitRowCounts(split="validation", rows=200, phishing_rows=60),
        contract.SplitRowCounts(split="test", rows=200, phishing_rows=60),
    ],
    input_files=[contract.InputFile(file_name="fictional-names.txt", sha256="0" * 64)],
    tranco_list_id=None,
)


COMBO_ASSESSMENT: Final = Assessment(
    outcome=AssessmentOutcome.PHISHING_SIGNS,
    reasons=(
        AssessmentReason(kind=AssessmentReasonKind.REPORTED_BY_FEED, detail="Listed by Phishunt"),
        AssessmentReason(
            kind=AssessmentReasonKind.NEWLY_REGISTERED,
            detail="Registered on 2026-12-07, 2 days before we first saw it",
        ),
    ),
)
FEED_ASSESSMENT: Final = Assessment(
    outcome=AssessmentOutcome.PHISHING_SIGNS,
    reasons=(
        AssessmentReason(
            kind=AssessmentReasonKind.REPORTED_BY_FEED, detail="Listed by OpenPhish and PhishTank"
        ),
        AssessmentReason(kind=AssessmentReasonKind.NOT_CAPTURED, detail="No page capture yet"),
    ),
)
SUBDOMAIN_ASSESSMENT: Final = Assessment(
    outcome=AssessmentOutcome.PROBABLY_LEGITIMATE,
    reasons=(
        AssessmentReason(
            kind=AssessmentReasonKind.BRAND_ONLY_IN_SUBDOMAIN,
            detail="The brand appears only in a subdomain of secure-portal.test",
        ),
        AssessmentReason(
            kind=AssessmentReasonKind.LONG_REGISTERED,
            detail="Registered on 2019-04-02, 7 years before we first saw it",
        ),
    ),
)


def build_candidate_assessor() -> FakeCandidateAssessor:
    """A fake assessor with the outcomes the module docstring lists."""
    return FakeCandidateAssessor(
        {COMBO_NAME: COMBO_ASSESSMENT, FEED_NAME: FEED_ASSESSMENT, SUBDOMAIN_NAME: SUBDOMAIN_ASSESSMENT}
    )


def build_site_snapshot() -> SiteSnapshot:
    """The hand-checked snapshot described in the module docstring."""
    return SiteSnapshot(
        generated_at=NOW,
        brands=(MAPLE, POLAR, AURORA),
        candidates=(COMBO, HOMOGLYPH, FEED, SUBDOMAIN, TYPO, UNSCORED, UNKNOWN_BRAND),
        sightings=SIGHTINGS,
        reported_urls=REPORTED_URLS,
        certificates=(COMBO_NEWER_CERTIFICATE, COMBO_OLDER_CERTIFICATE),
        evidence_by_candidate_id=EVIDENCE_BY_CANDIDATE_ID,
        risk_score_by_candidate_id=RISK_SCORE_BY_CANDIDATE_ID,
        campaigns=(MAPLE_CAMPAIGN, POLAR_CAMPAIGN),
        regulator_warnings=(OLDER_WARNING, RECENT_WARNING),
        job_runs=JOB_RUNS,
        source_fetches=SOURCE_FETCHES,
        stream_minutes=STREAM_MINUTES,
        vpn_preflight=VPN_REPORT,
        sandbox_preflight=SANDBOX_REPORT,
        sandbox_capture_count_24h=3,
        stream_bandwidth_mbps=4.321,
        data_bytes=1_000,
        disk_free_bytes=2_000,
    )


def build_empty_snapshot() -> SiteSnapshot:
    """A snapshot from a pipeline that has collected nothing yet: no preflight reports either."""
    return SiteSnapshot(
        generated_at=NOW,
        brands=(MAPLE, POLAR, AURORA),
        candidates=(),
        sightings=(),
        reported_urls=(),
        certificates=(),
        evidence_by_candidate_id={},
        risk_score_by_candidate_id={},
        campaigns=(),
        regulator_warnings=(),
        job_runs=(),
        source_fetches=(),
        stream_minutes=(),
        vpn_preflight=None,
        sandbox_preflight=None,
    )


def build_reordered_snapshot(snapshot: SiteSnapshot) -> SiteSnapshot:
    """The same snapshot with every collection in reverse order, for determinism checks."""
    return replace(
        snapshot,
        brands=snapshot.brands[::-1],
        candidates=snapshot.candidates[::-1],
        sightings=snapshot.sightings[::-1],
        reported_urls=snapshot.reported_urls[::-1],
        certificates=snapshot.certificates[::-1],
        evidence_by_candidate_id=dict(reversed(list(snapshot.evidence_by_candidate_id.items()))),
        risk_score_by_candidate_id=dict(reversed(list(snapshot.risk_score_by_candidate_id.items()))),
        campaigns=snapshot.campaigns[::-1],
        regulator_warnings=snapshot.regulator_warnings[::-1],
        job_runs=snapshot.job_runs[::-1],
        source_fetches=snapshot.source_fetches[::-1],
        stream_minutes=snapshot.stream_minutes[::-1],
    )


def make_png(width: int = 64, height: int = 40) -> bytes:
    """A real PNG of the given size."""
    buffer = io.BytesIO()
    Image.new("RGB", (width, height), (40, 70, 120)).save(buffer, format="PNG")
    return buffer.getvalue()


class FakeScreenshotStore:
    """Serves screenshot PNGs from memory and records which captures were asked for."""

    def __init__(self, png_bytes_by_capture_id: Mapping[CaptureId, bytes]) -> None:
        self._png_bytes_by_capture_id = dict(png_bytes_by_capture_id)
        self.requested_capture_ids: list[CaptureId] = []

    def read_screenshot_png(self, capture_id: CaptureId) -> bytes | None:
        self.requested_capture_ids.append(capture_id)
        return self._png_bytes_by_capture_id.get(capture_id)


def build_screenshot_store() -> FakeScreenshotStore:
    """The combo candidate's capture has a screenshot; the homoglyph candidate's capture has none."""
    return FakeScreenshotStore({COMBO_CAPTURE_ID: make_png()})


class FakeGraphLayout(GraphLayout):
    """Puts nodes on a line in campaign order (candidates by id, then signals), and can leave nodes out."""

    def __init__(
        self,
        *,
        left_out_node_ids: frozenset[str] = frozenset(),
        unplaceable_node_ids: frozenset[str] = frozenset(),
    ) -> None:
        self._left_out_node_ids = left_out_node_ids
        self._unplaceable_node_ids = unplaceable_node_ids
        self.laid_out_campaigns: list[list[Campaign]] = []

    @override
    def position_nodes(self, campaigns: Sequence[Campaign]) -> list[NodePosition]:
        self.laid_out_campaigns.append(list(campaigns))
        node_ids = [
            node_id
            for campaign in campaigns
            for node_id in (
                *sorted(campaign.candidate_ids),
                *(signal.node_id for signal in campaign.shared_signals),
            )
        ]
        return [
            NodePosition(
                node_id=node_id,
                x=float("nan") if node_id in self._unplaceable_node_ids else round(-0.9 + 0.1 * index, 4),
                y=0.25,
            )
            for index, node_id in enumerate(node_ids)
            if node_id not in self._left_out_node_ids
        ]


@functools.cache
def build_test_split_insights() -> contract.TestSplitInsights:
    """The fake risk model's described test split: the demo's synthetic one, built once (it is slow)."""
    return build_demo_model_insights(
        (), thresholds=THRESHOLDS, model_version=FAKE_MODEL_VERSION, generated_at=NOW
    ).test_split
