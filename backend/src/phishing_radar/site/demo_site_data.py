import hashlib
import io
import math
import random
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, date, datetime, timedelta
from typing import Final, Literal

from PIL import Image, ImageDraw

from phishing_radar.assessments.interfaces.candidate_assessor import CandidateAssessor
from phishing_radar.assessments.models.assessment import AssessmentOutcome
from phishing_radar.brands.models.brand import Brand, BrandCategory, BrandId
from phishing_radar.campaigns.models.campaign import SharedSignal, SignalKind
from phishing_radar.candidates.models.candidate import Candidate, CandidateId, candidate_id_for
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.models.certificate_stream_minute import (
    CertificateStreamMinute,
    minute_start_of,
)
from phishing_radar.certificates.models.live_activity import LIVE_MINUTE_COUNT, ONE_MINUTE, LiveActivity
from phishing_radar.certificates.models.lookalike_sighting import LookalikeSighting
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.job_run import JobState, SourceState
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.default_page import DefaultPage
from phishing_radar.evidence.models.evidence import Evidence, PageRecord, RegistrationRecord, VisualBrandMatch
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.evidence.models.page_destination_kind import PageDestinationKind
from phishing_radar.evidence.models.redirect_step import RedirectMethod
from phishing_radar.evidence.models.site_builder import SiteBuilder, SiteBuilderClue
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.regulators.models.regulator_warning import RegulatorWarningKind
from phishing_radar.scoring.interfaces.score_combiner import ScoreCombiner
from phishing_radar.scoring.models.combined_score import AssessedCandidate, CombinedScore
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore, RiskThresholds, ScoreReason
from phishing_radar.site import contract
from phishing_radar.site.candidate_details_files import split_candidate_details
from phishing_radar.site.combined_score_file_builder import CombinedScoreFileBuilder
from phishing_radar.site.defanged_assessment import defang_assessment
from phishing_radar.site.defanged_combined_score import defang_combined_score
from phishing_radar.site.defanged_text import defang_domain_name
from phishing_radar.site.demo_candidate_details import DEMO_MODEL_VERSION, build_demo_candidate_details
from phishing_radar.site.demo_model_insights import build_demo_model_insights
from phishing_radar.site.demo_reviews import build_demo_reviews
from phishing_radar.site.demo_visual_checks import DEMO_MATCH_THRESHOLDS
from phishing_radar.site.live_activity_file_builder import LiveActivityFileBuilder
from phishing_radar.site.published_candidate import SCORE_DECIMALS

DEMO_GENERATED_AT: Final = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
DEMO_LIVE_DELAY: Final = timedelta(minutes=11, seconds=52)
DEMO_THRESHOLDS: Final = RiskThresholds(high=0.85, medium=0.6)
DEMO_CANDIDATE_COUNT: Final = 160
DEMO_SCREENSHOT_SIZE: Final = (640, 400)
CYRILLIC_SMALL_A: Final = "\N{CYRILLIC SMALL LETTER A}"
HOMOGLYPH_CYRILLIC_SHARE: Final = 0.5
CERTIFICATE_STREAM_SHARE: Final = 0.85
STREAM_AND_FEED_SHARE: Final = 0.12
REGISTRATION_AGE_DAYS: Final = (0, 2, 5, 20, 60, 150, 400, 900, 2600)
EXTRA_SIGHTING_DAY_SHARE: Final = 0.6
MISSING_REGISTRATION_SHARE: Final = 0.25
MISSING_HOSTING_SHARE: Final = 0.35
MISSING_CERTIFICATE_SHARE: Final = 0.2
MISSING_PAGE_SHARE: Final = 0.7
LOGIN_FORM_SHARE: Final = 0.7
DEMO_LOADED_FROM_HOSTS: Final = (
    "cdn.example.net",
    "static.example.org",
    "img.example.com",
    "fonts.example.net",
)
DEMO_SIGN_SHARE_OUT_OF_256: Final = 80
DEMO_BRAND_SITE_SHARE_OUT_OF_256: Final = 128
DEMO_UNREAD_HTML_SHARE_OUT_OF_256: Final = 26
MIN_CAMPAIGN_SIZE: Final = 2
MAX_CAMPAIGN_SIZE: Final = 12
DEMO_PUBLIC_SUFFIX_LIST_TEXT: Final = """\
// The suffixes the demo's names use, in the public_suffix_list.dat format. Anyone can make a site under
// freehost.example, as under a real free-hosting suffix.
// ===BEGIN ICANN DOMAINS===
test
example
invalid
example.com
example.net
example.org
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
freehost.example
// ===END PRIVATE DOMAINS===
"""


@dataclass(frozen=True, slots=True, kw_only=True)
class _DemoBrand:
    brand_id: str
    display_name: str
    category: BrandCategory
    official_domain_name: str
    keyword: str
    weight: int
    product_word: str | None = None

    @property
    def brand(self) -> Brand:
        product_words = frozenset() if self.product_word is None else frozenset({self.product_word})
        return Brand(
            id=BrandId(self.brand_id),
            display_name=self.display_name,
            category=self.category,
            official_domain_names=frozenset({DomainName(self.official_domain_name)}),
            keywords=frozenset({self.keyword}) | product_words,
            product_words=product_words,
        )


_BRANDS: Final = (
    _DemoBrand(
        brand_id="maple-ridge-bank",
        display_name="Maple Ridge Bank",
        category=BrandCategory.BANK,
        official_domain_name="mapleridgebank.test",
        keyword="mapleridgebank",
        weight=9,
    ),
    _DemoBrand(
        brand_id="northwind-credit-union",
        display_name="Northwind Credit Union",
        category=BrandCategory.CREDIT_UNION,
        official_domain_name="northwindcu.test",
        keyword="northwindcu",
        weight=5,
    ),
    _DemoBrand(
        brand_id="aurora-invest",
        display_name="Aurora Invest",
        category=BrandCategory.INVESTING,
        official_domain_name="aurorainvest.test",
        keyword="aurorainvest",
        weight=6,
    ),
    _DemoBrand(
        brand_id="polarpay",
        display_name="PolarPay",
        category=BrandCategory.PAYMENTS,
        official_domain_name="polarpay.test",
        keyword="polarpay",
        weight=8,
    ),
    _DemoBrand(
        brand_id="harbourline-trust",
        display_name="Harbourline Trust",
        category=BrandCategory.BANK,
        official_domain_name="harbourlinetrust.test",
        keyword="harbourline",
        weight=4,
    ),
    _DemoBrand(
        brand_id="cedar-wallet",
        display_name="Cedar Wallet",
        category=BrandCategory.FINTECH,
        official_domain_name="cedarwallet.test",
        keyword="cedarwallet",
        weight=3,
    ),
    _DemoBrand(
        brand_id="lumen-bank",
        display_name="Lumen Bank",
        category=BrandCategory.BANK,
        official_domain_name="lumenbank.test",
        keyword="lumenbank",
        weight=3,
        product_word="quickweb",
    ),
    _DemoBrand(
        brand_id="revenue-office",
        display_name="Federal Revenue Office",
        category=BrandCategory.GOVERNMENT,
        official_domain_name="revenueoffice.test",
        keyword="revenueoffice",
        weight=4,
    ),
)

_PHISHING_WORDS: Final = ("login", "secure", "verify", "account", "update", "online", "refund", "access")
_REGISTRABLE_SUFFIXES: Final = ("test", "test", "test", "example", "invalid", "example.com", "example.net")
_MATCH_KIND_WEIGHTS: Final = {
    MatchKind.COMBO: 34,
    MatchKind.TYPO: 18,
    MatchKind.HOMOGLYPH: 12,
    MatchKind.BRAND_IN_SUBDOMAIN: 14,
    MatchKind.TLD_SWAP: 8,
    MatchKind.INSERTION: 9,
    MatchKind.FEED_TARGET: 5,
}
_LIVE_SEED: Final = 11
_LIVE_CERTIFICATES_PER_MINUTE: Final = 8_664
_LIVE_PRECERTIFICATE_SHARE: Final = 0.5
_LIVE_SIGHTING_SECONDS_AGO: Final = (26, 133, 247, 395, 538, 702, 1_140, 1_655, 2_380, 3_090)
_LIVE_NEW_NAME_PLACES: Final = frozenset({1, 4})
_LIVE_NEW_MATCHES: Final = (
    ("polarpay", MatchKind.COMBO, "polarpay-wallet-verify.test", "polarpay"),
    ("northwind-credit-union", MatchKind.COMBO, "northwindcu-card-unlock.test", "northwindcu"),
)
_LIVE_NEW_SCORES: Final = {
    "polarpay-wallet-verify.test": (
        0.91,
        (
            ("brand_with_phishing_word", "Brand word + 'verify'", 1.42),
            ("phishing_word_count", "2 phishing words, like 'wallet'", 0.63),
            ("hyphen_count", "2 hyphens", 0.21),
        ),
    ),
    "northwindcu-card-unlock.test": (
        0.64,
        (
            ("phishing_word_count", "2 phishing words, like 'unlock'", 0.88),
            ("name_length", "Name is 28 characters", 0.31),
            ("top_level_domain", "Ends in .test", -0.18),
        ),
    ),
}
_REASON_LABELS: Final = (
    ("brand_with_phishing_word", "Brand word + 'login'"),
    ("domain_age_days", "Registered 2 days ago"),
    ("lookalike_letters", "Look-alike letters"),
    ("brand_similarity", "Close to brand name"),
    ("free_hosting_suffix", "Free hosting"),
    ("hyphen_count", "Many hyphens"),
    ("digit_count", "Digits in name"),
    ("name_entropy", "Random-looking name"),
    ("has_login_form", "Login form on page"),
    ("name_length", "Long name"),
    ("subdomain_depth", "Deep subdomains"),
    ("reported_by_feed", "Listed by a feed"),
)
_REGISTRARS: Final = ("Example Registrar Inc.", "Demo Names LLC", "Sample Domains Ltd.", "Test Registry Co.")
_ISSUERS: Final = ("Example CA", "Demo Trust Services", "Sample Encrypt")
_COUNTRIES: Final = ("CA", "US", "NL", "DE", "FR", "SG", "LT")
_JOB_NAMES: Final = (
    "collect-feeds",
    "collect-regulator-warnings",
    "find-lookalikes",
    "enrich-candidates",
    "score-candidates",
    "build-campaigns",
    "publish",
    "watch-certificates",
)
_PAGE_TITLE_TEMPLATES: Final = (
    "Sign in · {brand}",
    "{brand} · Online banking",
    "Verify your identity · {brand}",
    "{brand} secure access",
    "Account locked · {brand}",
)


_DEMO_PARAMETERS: Final = contract.TrainingParameters(
    seed=7,
    tranco_row_limit=250_000,
    num_threads=3,
    boosting_rounds=400,
    num_leaves=31,
    learning_rate=0.05,
    min_data_in_leaf=40,
    feature_fraction=0.9,
    bagging_fraction=0.8,
    lambda_l2=1.0,
    top_level_domain_min_count=50,
    max_top_level_domains=100,
    validation_share=0.15,
    test_share=0.15,
)
_DEMO_SPLITS: Final = (
    contract.SplitRowCounts(split="train", rows=288_400, phishing_rows=82_600),
    contract.SplitRowCounts(split="validation", rows=61_800, phishing_rows=17_700),
    contract.SplitRowCounts(split="test", rows=61_800, phishing_rows=17_700),
)
_DEMO_SOURCE_ROW_COUNTS: Final = (
    contract.SourceRowCounts(
        source="demo_phishing_names",
        license="Synthetic",
        rows_read=131_500,
        ip_hosts_skipped=900,
        unparseable_rows_skipped=120,
        public_suffix_names_skipped=380,
        official_domain_names_dropped=0,
        conflicting_rows_dropped=6_100,
        duplicate_rows_dropped=6_000,
        phishing_rows_kept=118_000,
        legitimate_rows_kept=0,
    ),
    contract.SourceRowCounts(
        source="demo_legitimate_names",
        license="Synthetic",
        rows_read=320_000,
        ip_hosts_skipped=0,
        unparseable_rows_skipped=40,
        public_suffix_names_skipped=1_200,
        official_domain_names_dropped=30,
        conflicting_rows_dropped=2_730,
        duplicate_rows_dropped=22_000,
        phishing_rows_kept=0,
        legitimate_rows_kept=294_000,
    ),
)


type _DemoDestinationKind = Literal[PageDestinationKind.OWN_SITE, PageDestinationKind.BRAND_SITE]


type _DemoRedirect = tuple[_DemoDestinationKind, RedirectMethod, int | None]


@dataclass(frozen=True, slots=True, kw_only=True)
class _Showcase:
    """A hand-made candidate for one assessment rule."""

    name: str
    brand_id: str
    match_kind: MatchKind
    matched_text: str
    risk_score: float
    hours_ago: int
    sources: tuple[SightingSource, ...]
    registered_on: date | None
    page_title: str | None
    registrar: str = _REGISTRARS[0]
    page_destination_kind: _DemoDestinationKind = PageDestinationKind.OWN_SITE
    site_builders: tuple[tuple[SiteBuilder, SiteBuilderClue], ...] = ()
    redirects: tuple[_DemoRedirect, ...] | None = None
    certificate_group: str | None = None


_STREAM_ONLY: Final = (SightingSource.CERTIFICATE_STREAM,)
_SHOWCASES: Final = (
    _Showcase(
        name="mapleridgebank-sb.staffportal.example",
        brand_id="maple-ridge-bank",
        match_kind=MatchKind.BRAND_IN_SUBDOMAIN,
        matched_text="mapleridgebank",
        risk_score=0.934,
        hours_ago=30,
        sources=_STREAM_ONLY,
        registered_on=date(2018, 8, 4),
        page_title="Checking your browser",
    ),
    _Showcase(
        name="polarpaychile.deskbooking.test",
        brand_id="polarpay",
        match_kind=MatchKind.BRAND_IN_SUBDOMAIN,
        matched_text="polarpay",
        risk_score=0.912,
        hours_ago=52,
        sources=_STREAM_ONLY,
        registered_on=date(2006, 3, 15),
        page_title="DeskBooking Software",
    ),
    _Showcase(
        name="charts.aurorainvest.esgreports.example.com",
        brand_id="aurora-invest",
        match_kind=MatchKind.BRAND_IN_SUBDOMAIN,
        matched_text="aurorainvest",
        risk_score=0.887,
        hours_ago=75,
        sources=_STREAM_ONLY,
        registered_on=date(2020, 5, 1),
        page_title=None,
    ),
    _Showcase(
        name="authentication.harbourline-verificated.example",
        brand_id="harbourline-trust",
        match_kind=MatchKind.COMBO,
        matched_text="harbourline",
        risk_score=0.881,
        hours_ago=470,
        sources=_STREAM_ONLY,
        registered_on=date(2026, 11, 18),
        page_title="Suspected phishing site | Cloudflare",
    ),
    _Showcase(
        name="www.mapleridgebank.test.cargo-depot.example",
        brand_id="maple-ridge-bank",
        match_kind=MatchKind.BRAND_IN_SUBDOMAIN,
        matched_text="mapleridgebank.test",
        risk_score=0.902,
        hours_ago=500,
        sources=_STREAM_ONLY,
        registered_on=date(2011, 2, 1),
        page_title=None,
    ),
    _Showcase(
        name="polarpay-669.freehost.example",
        brand_id="polarpay",
        match_kind=MatchKind.COMBO,
        matched_text="polarpay",
        risk_score=0.951,
        hours_ago=480,
        sources=(SightingSource.PHISHUNT,),
        registered_on=None,
        page_title=None,
    ),
    _Showcase(
        name="login.revenueoffice.helpdesk-cloud.example",
        brand_id="revenue-office",
        match_kind=MatchKind.BRAND_IN_SUBDOMAIN,
        matched_text="revenueoffice",
        risk_score=0.866,
        hours_ago=530,
        sources=_STREAM_ONLY,
        registered_on=date(2016, 9, 12),
        page_title=None,
    ),
    _Showcase(
        name="northwindcu-rewards.example",
        brand_id="northwind-credit-union",
        match_kind=MatchKind.COMBO,
        matched_text="northwindcu",
        risk_score=0.742,
        hours_ago=60,
        sources=_STREAM_ONLY,
        registered_on=date(2026, 5, 20),
        page_title="Coming soon",
    ),
    _Showcase(
        name="mapleridgebank-rewards.example",
        brand_id="maple-ridge-bank",
        match_kind=MatchKind.COMBO,
        matched_text="mapleridgebank",
        risk_score=0.917,
        hours_ago=140,
        sources=_STREAM_ONLY,
        registered_on=date(2024, 3, 11),
        page_title=None,
        registrar="MarkMonitor",
        certificate_group="maple-ridge-bank-estate",
    ),
    _Showcase(
        name="polarpay.brandable-names.example",
        brand_id="polarpay",
        match_kind=MatchKind.BRAND_IN_SUBDOMAIN,
        matched_text="polarpay",
        risk_score=0.874,
        hours_ago=260,
        sources=_STREAM_ONLY,
        registered_on=None,
        page_title="brandable-names.example is for sale",
    ),
    _Showcase(
        name="cedarwallet-recovery.example",
        brand_id="cedar-wallet",
        match_kind=MatchKind.COMBO,
        matched_text="cedarwallet",
        risk_score=0.412,
        hours_ago=20,
        sources=_STREAM_ONLY,
        registered_on=date(2026, 12, 7),
        page_title="Cedar Wallet · Restore access",
        site_builders=((SiteBuilder.LOVABLE, SiteBuilderClue.PAGE_CODE),),
        redirects=(),
    ),
    _Showcase(
        name="www.cedarwallet-recovery.example",
        brand_id="cedar-wallet",
        match_kind=MatchKind.COMBO,
        matched_text="cedarwallet",
        risk_score=0.371,
        hours_ago=20,
        sources=_STREAM_ONLY,
        registered_on=date(2026, 12, 7),
        page_title=None,
    ),
    _Showcase(
        name="login.cedarwallet-recovery.example",
        brand_id="cedar-wallet",
        match_kind=MatchKind.COMBO,
        matched_text="cedarwallet",
        risk_score=0.633,
        hours_ago=19,
        sources=_STREAM_ONLY,
        registered_on=date(2026, 12, 7),
        page_title=None,
    ),
    _Showcase(
        name="quickweb-design.example",
        brand_id="lumen-bank",
        match_kind=MatchKind.COMBO,
        matched_text="quickweb",
        risk_score=0.828,
        hours_ago=310,
        sources=_STREAM_ONLY,
        registered_on=date(2021, 6, 1),
        page_title="QuickWeb Design Studio",
    ),
    _Showcase(
        name="www.mapleridgebankfinancialgroup.test",
        brand_id="maple-ridge-bank",
        match_kind=MatchKind.COMBO,
        matched_text="mapleridgebank",
        risk_score=0.893,
        hours_ago=140,
        sources=_STREAM_ONLY,
        registered_on=date(2014, 3, 2),
        page_title="Personal banking | Maple Ridge Bank",
        page_destination_kind=PageDestinationKind.BRAND_SITE,
        redirects=((PageDestinationKind.BRAND_SITE, RedirectMethod.PAGE, None),),
    ),
    _Showcase(
        name="mapleridgebank.example.net",
        brand_id="maple-ridge-bank",
        match_kind=MatchKind.TLD_SWAP,
        matched_text="mapleridgebank",
        risk_score=0.958,
        hours_ago=146,
        sources=_STREAM_ONLY,
        registered_on=None,
        page_title="Personal banking | Maple Ridge Bank",
        page_destination_kind=PageDestinationKind.BRAND_SITE,
        redirects=((PageDestinationKind.BRAND_SITE, RedirectMethod.HTTP, 301),),
        certificate_group="maple-ridge-bank-estate",
    ),
)
_SHOWCASE_REASONS: Final = (
    contract.ScoreReasonRecord(feature="brand_similarity", label="Close to brand name", contribution=0.71),
    contract.ScoreReasonRecord(feature="subdomain_depth", label="Deep subdomains", contribution=0.38),
    contract.ScoreReasonRecord(feature="name_length", label="Long name", contribution=-0.12),
)


@dataclass(frozen=True, slots=True, kw_only=True)
class DemoSiteData:
    """The demo's contract files by name, and its screenshot PNGs by file name."""

    model_by_file_name: dict[str, contract.ContractModel]
    png_bytes_by_file_name: dict[str, bytes]


@dataclass(frozen=True, slots=True, kw_only=True)
class _DemoFacts:
    """Everything a demo record shows about its candidate besides the name and the match."""

    first_seen_at: datetime
    last_seen_at: datetime
    sources: list[SightingSource]
    sightings_by_day: list[contract.DayCount]
    risk_score: float
    reasons: list[contract.ScoreReasonRecord]
    registration: contract.RegistrationFacts | None
    hosting: contract.HostingFacts | None
    certificate: contract.CertificateFacts | None
    page: contract.PageFacts | None


@dataclass(slots=True, kw_only=True)
class _DemoCandidate:
    """A drawn candidate's record, with the candidate and facts behind it for assessing it again."""

    record: contract.CandidateRecord
    brand: _DemoBrand
    candidate: Candidate
    facts: _DemoFacts


class DemoSiteDataBuilder:
    """Builds the same synthetic dataset every time for a given seed and the same rules."""

    def __init__(
        self,
        assessor: CandidateAssessor,
        score_combiner: ScoreCombiner,
        registrable_name_finder: RegistrableDomainNameFinder,
        seed: int = 7,
        generated_at: datetime = DEMO_GENERATED_AT,
    ) -> None:
        self._assessor = assessor
        self._score_combiner = score_combiner
        self._registrable_name_finder = registrable_name_finder
        self._random = random.Random(seed)  # noqa: S311
        self._generated_at = generated_at
        self._window_start = (generated_at - timedelta(days=contract.WINDOW_DAYS - 1)).date()

    def build(self) -> DemoSiteData:
        screenshot_names = [f"{index:016x}.png" for index in range(1, 4)]
        candidates = self._build_candidates(screenshot_names)
        campaigns = self._assign_campaigns(candidates)
        warnings = self._regulator_warnings([candidate.record for candidate in candidates])
        self._link_warnings(candidates, warnings)
        showcase_candidates = [self._showcase_candidate(showcase) for showcase in _SHOWCASES]
        campaigns = [*campaigns, *self._certificate_campaigns(showcase_candidates)]
        shown = [*candidates, *showcase_candidates]
        shown.sort(key=lambda candidate: candidate.record.risk_score, reverse=True)
        name_record_by_id = {candidate.record.candidate_id: candidate.record for candidate in shown}
        combined_scores = self._combine(shown, campaigns)
        records = sorted(
            (self._published_record(candidate, combined_scores) for candidate in shown),
            key=lambda record: record.risk_score,
            reverse=True,
        )
        record_by_id = {record.candidate_id: record for record in records}
        campaigns = _rescored_campaigns(campaigns, record_by_id, self._score_combiner.thresholds)
        combined_score_builder = CombinedScoreFileBuilder(self._generated_at, self._score_combiner)
        model_by_file_name: dict[str, contract.ContractModel] = {
            "manifest.json": self._manifest(),
            "overview.json": self._overview(records, len(campaigns)),
            "candidates.json": contract.CandidatesFile(generated_at=self._generated_at, candidates=records),
            **split_candidate_details(
                build_demo_candidate_details(
                    [name_record_by_id[record.candidate_id] for record in records],
                    warnings,
                    brands=[brand.brand for brand in _BRANDS],
                    thresholds=DEMO_THRESHOLDS,
                    generated_at=self._generated_at,
                )
            ),
            "campaigns.json": contract.CampaignsFile(generated_at=self._generated_at, campaigns=campaigns),
            "graph.json": _graph(campaigns, record_by_id, self._generated_at),
            "brands.json": self._brands(records),
            "regulator-warnings.json": warnings,
            "model.json": self._model(),
            "model-insights.json": build_demo_model_insights(
                list(name_record_by_id.values()),
                thresholds=DEMO_THRESHOLDS,
                model_version="risk-model-demo",
                generated_at=self._generated_at,
            ),
            "combined-score.json": combined_score_builder.build(combined_scores.values()),
            "reviews.json": build_demo_reviews(
                records, model_version="risk-model-demo", generated_at=self._generated_at
            ),
            "pipeline-health.json": self._pipeline_health(),
            "live.json": _live_activity_file(candidates, self._generated_at),
        }
        brand_name_by_screenshot = {
            candidate.record.page.screenshot.removeprefix("screenshots/"): candidate.brand.display_name
            for candidate in candidates
            if candidate.record.page is not None and candidate.record.page.screenshot is not None
        }
        png_bytes_by_file_name = {
            name: _screenshot_png(brand_name_by_screenshot[name], index)
            for index, name in enumerate(screenshot_names)
        }
        return DemoSiteData(
            model_by_file_name=model_by_file_name, png_bytes_by_file_name=png_bytes_by_file_name
        )

    def _build_candidates(self, screenshot_names: list[str]) -> list[_DemoCandidate]:
        candidates: list[_DemoCandidate] = []
        seen_names: set[str] = set()
        while len(candidates) < DEMO_CANDIDATE_COUNT:
            brand = self._random.choices(_BRANDS, weights=[brand.weight for brand in _BRANDS])[0]
            kinds = list(_MATCH_KIND_WEIGHTS)
            match_kind = self._random.choices(kinds, weights=list(_MATCH_KIND_WEIGHTS.values()))[0]
            name_text, matched_text = self._lookalike_name(brand, match_kind)
            if name_text in seen_names:
                continue
            seen_names.add(name_text)
            screenshot = (
                screenshot_names[len(candidates)] if len(candidates) < len(screenshot_names) else None
            )
            candidates.append(self._drawn_candidate(brand, match_kind, name_text, matched_text, screenshot))
        candidates.sort(key=lambda candidate: candidate.record.risk_score, reverse=True)
        return candidates

    def _lookalike_name(self, brand: _DemoBrand, match_kind: MatchKind) -> tuple[str, str]:
        word = self._random.choice(_PHISHING_WORDS)
        suffix = self._random.choice(_REGISTRABLE_SUFFIXES)
        builders = {
            MatchKind.TYPO: self._typo_name,
            MatchKind.HOMOGLYPH: self._homoglyph_name,
            MatchKind.BRAND_IN_SUBDOMAIN: self._subdomain_name,
            MatchKind.TLD_SWAP: self._tld_swap_name,
            MatchKind.INSERTION: self._insertion_name,
            MatchKind.FEED_TARGET: self._feed_target_name,
            MatchKind.COMBO: self._combo_name,
        }
        return builders[match_kind](brand, word, suffix)

    def _typo_name(self, brand: _DemoBrand, _word: str, suffix: str) -> tuple[str, str]:
        position = self._random.randrange(1, len(brand.keyword) - 1)
        typo = brand.keyword[:position] + brand.keyword[position + 1 :]
        return f"{typo}.{suffix}", typo

    def _homoglyph_name(self, brand: _DemoBrand, word: str, suffix: str) -> tuple[str, str]:
        keyword = brand.keyword
        if self._random.random() < HOMOGLYPH_CYRILLIC_SHARE:
            lookalike = keyword.replace("a", CYRILLIC_SMALL_A, 1)
        else:
            lookalike = keyword.replace("m", "rn")
        if lookalike == keyword:
            lookalike = keyword.replace("o", "0", 1)
        return f"{lookalike}-{word}.{suffix}", lookalike

    def _subdomain_name(self, brand: _DemoBrand, word: str, suffix: str) -> tuple[str, str]:
        host = self._random.choice(("portal-host", "cloud-pages", "sites-demo", "web-app"))
        return f"{brand.keyword}.{word}.{host}{self._random.randint(1, 99)}.{suffix}", brand.keyword

    def _tld_swap_name(self, brand: _DemoBrand, _word: str, _suffix: str) -> tuple[str, str]:
        return f"{brand.keyword}.{self._random.choice(('example', 'invalid', 'example.org'))}", brand.keyword

    def _insertion_name(self, brand: _DemoBrand, _word: str, suffix: str) -> tuple[str, str]:
        middle = len(brand.keyword) // 2
        name = f"{brand.keyword[:middle]}-{brand.keyword[middle:]}{self._random.randint(1, 9)}"
        return f"{name}.{suffix}", brand.keyword

    def _feed_target_name(self, brand: _DemoBrand, word: str, suffix: str) -> tuple[str, str]:
        token = hashlib.sha256(f"{brand.brand_id}{self._random.random()}".encode()).hexdigest()[:6]
        return f"x{token}-{word}.{suffix}", brand.display_name

    def _combo_name(self, brand: _DemoBrand, word: str, suffix: str) -> tuple[str, str]:
        name = (
            f"{word}-{brand.keyword}"
            if self._random.random() < HOMOGLYPH_CYRILLIC_SHARE
            else f"{brand.keyword}-{word}"
        )
        return f"{name}.{suffix}", brand.keyword

    def _drawn_candidate(
        self,
        brand: _DemoBrand,
        match_kind: MatchKind,
        name_text: str,
        matched_text: str,
        screenshot: str | None,
    ) -> _DemoCandidate:
        domain_name = DomainName.parse(name_text)
        risk_score = self._risk_score(match_kind)
        first_seen_at = self._random_time()
        last_seen_at = min(self._generated_at, first_seen_at + timedelta(hours=self._random.randint(0, 240)))
        sources = self._sources(match_kind)
        sightings_by_day = self._sightings_by_day(first_seen_at, last_seen_at)
        facts = _DemoFacts(
            first_seen_at=first_seen_at,
            last_seen_at=last_seen_at,
            sources=sources,
            sightings_by_day=sightings_by_day,
            risk_score=risk_score,
            reasons=self._reasons(risk_score),
            registration=self._registration(first_seen_at),
            hosting=self._hosting(),
            certificate=self._certificate(first_seen_at),
            page=self._page(brand, first_seen_at, screenshot, domain_name),
        )
        candidate = _demo_candidate(domain_name, brand, match_kind, matched_text, facts)
        assessment = self._assess(candidate, brand, facts, is_named_in_regulator_warning=False)
        return _DemoCandidate(
            record=_demo_record(candidate, brand, facts, assessment),
            brand=brand,
            candidate=candidate,
            facts=facts,
        )

    def _showcase_candidate(self, showcase: _Showcase) -> _DemoCandidate:
        brand = next(brand for brand in _BRANDS if brand.brand_id == showcase.brand_id)
        first_seen_at = self._generated_at - timedelta(hours=showcase.hours_ago)
        facts = _DemoFacts(
            first_seen_at=first_seen_at,
            last_seen_at=first_seen_at + timedelta(hours=1),
            sources=sorted(showcase.sources),
            sightings_by_day=[contract.DayCount(date=first_seen_at.date(), count=2)],
            risk_score=showcase.risk_score,
            reasons=list(_SHOWCASE_REASONS),
            registration=self._showcase_registration(showcase),
            hosting=None,
            certificate=contract.CertificateFacts(
                issuer=_ISSUERS[0], not_before=first_seen_at - timedelta(minutes=10), san_count=1
            ),
            page=self._showcase_page(showcase, first_seen_at),
        )
        candidate = _demo_candidate(
            DomainName.parse(showcase.name), brand, showcase.match_kind, showcase.matched_text, facts
        )
        assessment = self._assess(candidate, brand, facts, is_named_in_regulator_warning=False)
        return _DemoCandidate(
            record=_demo_record(candidate, brand, facts, assessment),
            brand=brand,
            candidate=candidate,
            facts=facts,
        )

    def _showcase_registration(self, showcase: _Showcase) -> contract.RegistrationFacts | None:
        if showcase.registered_on is None:
            return None
        return contract.RegistrationFacts(
            registered_on=showcase.registered_on,
            registrar=showcase.registrar,
            age_days=(self._generated_at.date() - showcase.registered_on).days,
        )

    def _showcase_page(self, showcase: _Showcase, first_seen_at: datetime) -> contract.PageFacts | None:
        if showcase.page_title is None:
            return None
        index = _SHOWCASES.index(showcase) + 1
        brand = next(brand for brand in _BRANDS if brand.brand_id == showcase.brand_id)
        domain_name = DomainName.parse(showcase.name)
        default_page = DefaultPage.find(showcase.page_title)
        is_sandbox_page = showcase.redirects is not None
        return contract.PageFacts(
            title=showcase.page_title,
            has_login_form=False,
            destination=_demo_destination(showcase.page_destination_kind, domain_name, brand),
            form_targets=[],
            code=contract.PageCodeFacts(signs=[], loaded_from=[], loaded_from_count=0)
            if is_sandbox_page
            else None,
            brand_match=None,
            screenshot=None,
            captured_at=min(self._generated_at, first_seen_at + timedelta(hours=1)),
            urlscan_result_url=None
            if is_sandbox_page
            else f"https://urlscan.io/result/00000000-0000-4000-9000-{index:012x}/",
            default_page=None
            if default_page is None
            else contract.DefaultPageFacts(kind=default_page.kind, product_name=default_page.product_name),
            site_builders=[
                contract.SiteBuilderFacts(builder=builder, kind=builder.kind, clue=clue)
                for builder, clue in showcase.site_builders
            ],
            redirects=None
            if showcase.redirects is None
            else [
                contract.RedirectStepFacts(
                    kind=kind,
                    display_host=_demo_destination(kind, domain_name, brand).display_host,
                    method=method,
                    http_status=status,
                )
                for kind, method, status in showcase.redirects
            ],
        )

    def _assess(
        self,
        candidate: Candidate,
        brand: _DemoBrand,
        facts: _DemoFacts,
        *,
        is_named_in_regulator_warning: bool,
    ) -> contract.AssessmentRecord:
        assessment = self._assessor.assess(
            candidate,
            brand.brand,
            self._evidence(candidate, facts),
            is_named_in_regulator_warning=is_named_in_regulator_warning,
        )
        return defang_assessment(assessment)

    def _evidence(self, candidate: Candidate, facts: _DemoFacts) -> Evidence:
        registration = facts.registration
        return Evidence(
            candidate_id=candidate.candidate_id,
            registration=None
            if registration is None
            else RegistrationRecord(
                domain_name=candidate.domain_name,
                registered_on=registration.registered_on,
                registrar_name=registration.registrar,
                checked_at=self._generated_at,
            ),
            page=None if facts.page is None else _page_record(candidate, facts.page, self._generated_at),
        )

    def _combine(
        self, shown: Sequence[_DemoCandidate], campaigns: Sequence[contract.CampaignRecord]
    ) -> dict[CandidateId, CombinedScore]:
        assessed_candidates: list[AssessedCandidate] = []
        for demo_candidate in shown:
            evidence = self._evidence(demo_candidate.candidate, demo_candidate.facts)
            assessment = self._assessor.assess(
                demo_candidate.candidate,
                demo_candidate.brand.brand,
                evidence,
                is_named_in_regulator_warning=bool(demo_candidate.record.regulator_warning_ids),
            )
            assessed_candidates.append(
                AssessedCandidate(
                    candidate=demo_candidate.candidate,
                    brand=demo_candidate.brand.brand,
                    name_score=round(demo_candidate.facts.risk_score, SCORE_DECIMALS),
                    assessment=assessment,
                    evidence=evidence,
                )
            )
        return self._score_combiner.combine(assessed_candidates, _shared_signals(campaigns))

    def _published_record(
        self, demo_candidate: _DemoCandidate, combined_score_by_id: dict[CandidateId, CombinedScore]
    ) -> contract.CandidateRecord:
        name_record = demo_candidate.record
        domain_name = demo_candidate.candidate.domain_name
        registrable = self._registrable_name_finder.find_registrable_domain_name(domain_name) or domain_name
        combined_score = combined_score_by_id[demo_candidate.candidate.candidate_id]
        score = round(combined_score.value, SCORE_DECIMALS)
        return name_record.model_copy(
            update={
                "risk_score": score,
                "risk_level": self._score_combiner.thresholds.level_for(score),
                "combined_score": defang_combined_score(combined_score, name_record.risk_level),
                "registrable_domain_name": defang_domain_name(registrable),
            }
        )

    def _risk_score(self, match_kind: MatchKind) -> float:
        boost = {MatchKind.COMBO: 1.2, MatchKind.HOMOGLYPH: 1.5, MatchKind.FEED_TARGET: 1.4}.get(
            match_kind, 0.8
        )
        score = self._random.betavariate(1.3 * boost, 3.2)
        return round(min(0.999, max(0.001, score)), 3)

    def _reasons(self, risk_score: float) -> list[contract.ScoreReasonRecord]:
        chosen = self._random.sample(_REASON_LABELS, k=self._random.randint(3, 6))
        reasons = [
            contract.ScoreReasonRecord(
                feature=feature,
                label=label,
                contribution=round(self._random.uniform(-0.4, 1.2) * (risk_score + 0.2), 3),
            )
            for feature, label in chosen
        ]
        return sorted(reasons, key=lambda reason: abs(reason.contribution), reverse=True)

    def _sources(self, match_kind: MatchKind) -> list[SightingSource]:
        if match_kind is MatchKind.FEED_TARGET:
            return [SightingSource.PHISHTANK]
        pool = [source for source in SightingSource if source is not SightingSource.CERTIFICATE_BACKFILL]
        stream_draw = self._random.random()
        sampled = self._random.sample(pool, k=self._random.randint(0, 2))
        if stream_draw >= CERTIFICATE_STREAM_SHARE:
            return sorted(set(sampled) - {SightingSource.CERTIFICATE_STREAM}) or [SightingSource.PHISHUNT]
        feeds = set(sampled) if stream_draw < STREAM_AND_FEED_SHARE else set()
        return sorted({SightingSource.CERTIFICATE_STREAM} | feeds)

    def _sightings_by_day(self, first_seen_at: datetime, last_seen_at: datetime) -> list[contract.DayCount]:
        days: list[contract.DayCount] = []
        day = first_seen_at.date()
        while day <= last_seen_at.date():
            if day >= self._window_start and (
                day == first_seen_at.date() or self._random.random() < EXTRA_SIGHTING_DAY_SHARE
            ):
                days.append(contract.DayCount(date=day, count=self._random.randint(1, 6)))
            day += timedelta(days=1)
        return days or [contract.DayCount(date=last_seen_at.date(), count=1)]

    def _registration(self, first_seen_at: datetime) -> contract.RegistrationFacts | None:
        if self._random.random() < MISSING_REGISTRATION_SHARE:
            return None
        registered_on = first_seen_at.date() - timedelta(days=self._random.choice(REGISTRATION_AGE_DAYS))
        return contract.RegistrationFacts(
            registered_on=registered_on,
            registrar=self._random.choice(_REGISTRARS),
            age_days=(self._generated_at.date() - registered_on).days,
        )

    def _hosting(self) -> contract.HostingFacts | None:
        if self._random.random() < MISSING_HOSTING_SHARE:
            return None
        asn = self._random.randint(64496, 64520)
        return contract.HostingFacts(
            asn=asn, asn_name=f"Example Hosting {asn % 7}", country=self._random.choice(_COUNTRIES)
        )

    def _certificate(self, first_seen_at: datetime) -> contract.CertificateFacts | None:
        if self._random.random() < MISSING_CERTIFICATE_SHARE:
            return None
        return contract.CertificateFacts(
            issuer=self._random.choice(_ISSUERS),
            not_before=first_seen_at - timedelta(minutes=self._random.randint(1, 600)),
            san_count=self._random.randint(1, 4),
        )

    def _page(
        self, brand: _DemoBrand, first_seen_at: datetime, screenshot: str | None, domain_name: DomainName
    ) -> contract.PageFacts | None:
        if screenshot is None and self._random.random() < MISSING_PAGE_SHARE:
            return None
        has_login_form = self._random.random() < LOGIN_FORM_SHARE
        captured_at = min(self._generated_at, first_seen_at + timedelta(hours=self._random.randint(1, 30)))
        index = self._random.randint(0, 99)
        is_sandbox_capture = screenshot is not None
        similarity = round(self._random.uniform(0.6, 0.97), 3) if is_sandbox_capture else None
        return contract.PageFacts(
            title=f"Sign in · {brand.display_name}" if has_login_form else "Welcome",
            has_login_form=has_login_form,
            destination=_demo_destination(PageDestinationKind.OWN_SITE, domain_name, brand),
            form_targets=[
                contract.PageSiteFacts(
                    kind=PageDestinationKind.OWN_SITE, display_host=defang_domain_name(domain_name)
                )
            ]
            if has_login_form and is_sandbox_capture
            else [],
            code=_demo_page_code(domain_name, brand) if is_sandbox_capture else None,
            brand_match=contract.BrandMatchFacts(brand_id=brand.brand_id, similarity=similarity)
            if similarity is not None and similarity >= DEMO_MATCH_THRESHOLDS.min_similarity
            else None,
            screenshot=f"screenshots/{screenshot}" if screenshot is not None else None,
            captured_at=captured_at,
            urlscan_result_url=f"https://urlscan.io/result/00000000-0000-4000-8000-0000000000{index:02d}/",
        )

    def _random_time(self) -> datetime:
        seconds = self._random.randint(0, contract.WINDOW_DAYS * 86_400 - 1)
        return self._generated_at - timedelta(seconds=seconds)

    def _assign_campaigns(self, candidates: list[_DemoCandidate]) -> list[contract.CampaignRecord]:
        campaigns: list[contract.CampaignRecord] = []
        pool = list(candidates)
        self._random.shuffle(pool)
        for index in range(9):
            size = self._random.randint(MIN_CAMPAIGN_SIZE, MAX_CAMPAIGN_SIZE)
            members, pool = pool[:size], pool[size:]
            if len(members) < MIN_CAMPAIGN_SIZE:
                break
            campaigns.append(self._campaign(index, members))
        campaigns.sort(key=lambda campaign: campaign.max_risk_score, reverse=True)
        return campaigns

    def _campaign(self, index: int, members: list[_DemoCandidate]) -> contract.CampaignRecord:
        candidate_ids = sorted(member.record.candidate_id for member in members)
        campaign_id = f"cmp-{candidate_ids[0]}"
        for member in members:
            member.record = member.record.model_copy(update={"campaign_id": campaign_id})
        records = [member.record for member in members]
        max_score = max(record.risk_score for record in records)
        brand_ids = sorted({record.brand_id for record in records})
        lead_brand = members[0].brand.display_name
        signals = [
            contract.SharedSignal(
                kind=SignalKind.IP, value=f"192[.]0[.]2[.]{10 + index}", candidate_count=len(members)
            ),
            contract.SharedSignal(
                kind=SignalKind.ASN_DAY,
                value=f"AS{64500 + index} · 2026-12-0{1 + index % 8}",
                candidate_count=len(members),
            ),
        ]
        if index % 2 == 0:
            signals.append(
                contract.SharedSignal(
                    kind=SignalKind.PAGE_TITLE,
                    value=_PAGE_TITLE_TEMPLATES[index // 2 % len(_PAGE_TITLE_TEMPLATES)].format(
                        brand=lead_brand
                    ),
                    candidate_count=max(2, len(members) - 1),
                )
            )
        if index % 3 == 0:
            signals.append(
                contract.SharedSignal(
                    kind=SignalKind.CERTIFICATE,
                    value=hashlib.sha256(campaign_id.encode()).hexdigest()[:16],
                    candidate_count=2,
                )
            )
        return contract.CampaignRecord(
            campaign_id=campaign_id,
            label=f"{lead_brand} · {len(members)} domains",
            candidate_ids=candidate_ids,
            candidate_count=len(members),
            brand_ids=brand_ids,
            max_risk_score=max_score,
            risk_level=DEMO_THRESHOLDS.level_for(max_score),
            first_seen_at=min(record.first_seen_at for record in records),
            last_seen_at=max(record.last_seen_at for record in records),
            shared_signals=signals,
        )

    def _certificate_campaigns(
        self, showcase_candidates: Sequence[_DemoCandidate]
    ) -> list[contract.CampaignRecord]:
        members_by_group: dict[str, list[_DemoCandidate]] = {}
        for showcase, member in zip(_SHOWCASES, showcase_candidates, strict=True):
            if showcase.certificate_group is not None:
                members_by_group.setdefault(showcase.certificate_group, []).append(member)
        campaigns: list[contract.CampaignRecord] = []
        for members in members_by_group.values():
            candidate_ids = sorted(member.record.candidate_id for member in members)
            campaign_id = f"cmp-{candidate_ids[0]}"
            for member in members:
                member.record = member.record.model_copy(update={"campaign_id": campaign_id})
            records = [member.record for member in members]
            max_score = max(record.risk_score for record in records)
            campaigns.append(
                contract.CampaignRecord(
                    campaign_id=campaign_id,
                    label=f"{members[0].brand.display_name} · {len(members)} domains",
                    candidate_ids=candidate_ids,
                    candidate_count=len(members),
                    brand_ids=sorted({record.brand_id for record in records}),
                    max_risk_score=max_score,
                    risk_level=DEMO_THRESHOLDS.level_for(max_score),
                    first_seen_at=min(record.first_seen_at for record in records),
                    last_seen_at=max(record.last_seen_at for record in records),
                    shared_signals=[
                        contract.SharedSignal(
                            kind=SignalKind.CERTIFICATE,
                            value=hashlib.sha256(campaign_id.encode()).hexdigest()[:16],
                            candidate_count=len(members),
                        )
                    ],
                )
            )
        return campaigns

    def _overview(
        self, records: list[contract.CandidateRecord], campaign_count: int
    ) -> contract.OverviewFile:
        day_ago = self._generated_at - timedelta(days=1)
        new_24h = [record for record in records if record.first_seen_at >= day_ago]
        totals = contract.OverviewTotals(
            candidates=len(records),
            high=_count_level(records, RiskLevel.HIGH),
            medium=_count_level(records, RiskLevel.MEDIUM),
            low=_count_level(records, RiskLevel.LOW),
            phishing_signs=_count_outcome(records, AssessmentOutcome.PHISHING_SIGNS),
            probably_legitimate=_count_outcome(records, AssessmentOutcome.PROBABLY_LEGITIMATE),
            unclear=_count_outcome(records, AssessmentOutcome.UNCLEAR),
            new_24h=len(new_24h),
            high_24h=_count_level(new_24h, RiskLevel.HIGH),
            brands_targeted=len({record.brand_id for record in records}),
            campaigns=campaign_count,
            reported_urls_24h=sum(record.reported_url_count for record in new_24h) + 37,
            certificates_24h=12_480_311,
            by_registrable_domain_name=_registrable_domain_name_counts(records),
        )
        return contract.OverviewFile(
            generated_at=self._generated_at,
            window_days=30,
            totals=totals,
            daily=self._daily(records),
            by_brand=_by_brand(records, day_ago),
            by_match_kind=_by_match_kind(records),
            by_source=_by_source(records),
            by_tld=_by_tld(records),
            score_histogram=_score_histogram(records),
            newest_high=_newest_high(records),
        )

    def _daily(self, records: list[contract.CandidateRecord]) -> list[contract.DailyCount]:
        daily: list[contract.DailyCount] = []
        for offset in range(contract.WINDOW_DAYS):
            day = self._window_start + timedelta(days=offset)
            new = [record for record in records if record.first_seen_at.date() == day]
            daily.append(
                contract.DailyCount(
                    date=day,
                    candidates=len(new),
                    high=_count_level(new, RiskLevel.HIGH),
                    medium=_count_level(new, RiskLevel.MEDIUM),
                    low=_count_level(new, RiskLevel.LOW),
                    reported_urls=self._random.randint(900, 1600),
                    certificates=self._random.randint(11_000_000, 14_000_000),
                )
            )
        return daily

    def _brands(self, records: list[contract.CandidateRecord]) -> contract.BrandsFile:
        day_ago = self._generated_at - timedelta(days=1)
        brand_records: list[contract.BrandRecord] = []
        for brand in _BRANDS:
            mine = [record for record in records if record.brand_id == brand.brand_id]
            daily = [
                contract.DayCount(
                    date=self._window_start + timedelta(days=offset),
                    count=sum(
                        1
                        for record in mine
                        if record.first_seen_at.date() == self._window_start + timedelta(days=offset)
                    ),
                )
                for offset in range(contract.WINDOW_DAYS)
            ]
            brand_records.append(
                contract.BrandRecord(
                    brand_id=brand.brand_id,
                    display_name=brand.display_name,
                    category=brand.category,
                    official_domain_names=[brand.official_domain_name],
                    candidates=len(mine),
                    high=_count_level(mine, RiskLevel.HIGH),
                    new_24h=sum(1 for record in mine if record.first_seen_at >= day_ago),
                    last_seen_at=max((record.last_seen_at for record in mine), default=None),
                    daily=daily,
                )
            )
        brand_records.sort(key=lambda record: record.candidates, reverse=True)
        return contract.BrandsFile(generated_at=self._generated_at, brands=brand_records)

    def _regulator_warnings(self, records: list[contract.CandidateRecord]) -> contract.RegulatorWarningsFile:
        firms = (
            "Example Capital Markets",
            "Demo Crypto Yield",
            "Sample FX Partners",
            "Northstar Test Trading",
        )
        warnings: list[contract.RegulatorWarningRecord] = []
        for index, firm in enumerate(firms):
            slug = firm.lower().replace(" ", "-")
            linked = [records[index * 7].candidate_id] if index % 2 == 0 else []
            warnings.append(
                contract.RegulatorWarningRecord(
                    warning_id=hashlib.sha256(slug.encode()).hexdigest()[:12],
                    regulator="OSC",
                    kind=RegulatorWarningKind.INVESTOR_WARNING
                    if index % 3
                    else RegulatorWarningKind.INVESTOR_ALERT,
                    title=f"{firm} Ltd.",
                    published_on=self._generated_at.date() - timedelta(days=3 + index * 5),
                    url=f"https://www.example.org/investor-warnings/{slug}",
                    named_domain_names=[f"{slug}[.]test"],
                    candidate_ids=linked,
                )
            )
        return contract.RegulatorWarningsFile(generated_at=self._generated_at, warnings=warnings)

    def _link_warnings(
        self, candidates: list[_DemoCandidate], warnings: contract.RegulatorWarningsFile
    ) -> None:
        warning_ids_by_candidate_id: dict[str, list[str]] = {}
        for warning in warnings.warnings:
            for candidate_id in warning.candidate_ids:
                warning_ids_by_candidate_id.setdefault(candidate_id, []).append(warning.warning_id)
        for demo_candidate in candidates:
            warning_ids = warning_ids_by_candidate_id.get(demo_candidate.record.candidate_id, [])
            if not warning_ids:
                continue
            assessment = self._assess(
                demo_candidate.candidate,
                demo_candidate.brand,
                demo_candidate.facts,
                is_named_in_regulator_warning=True,
            )
            demo_candidate.record = demo_candidate.record.model_copy(
                update={"regulator_warning_ids": warning_ids, "assessment": assessment}
            )

    def _model(self) -> contract.ModelFile:
        pr_curve = [
            contract.PrPoint(recall=round(step / 100, 3), precision=round(1.0 - 0.32 * (step / 100) ** 6, 4))
            for step in range(1, 101)
        ]
        calibration = [
            contract.CalibrationPoint(
                predicted=round((bin_index + 0.5) / 10, 3),
                observed=round(
                    min(1.0, max(0.0, (bin_index + 0.5) / 10 + self._random.uniform(-0.04, 0.04))), 3
                ),
                count=self._random.randint(800, 9000),
            )
            for bin_index in range(10)
        ]
        importance = [
            contract.FeatureImportance(
                feature=feature, label=label, mean_abs_contribution=round(1.4 / (rank + 1), 4)
            )
            for rank, (feature, label) in enumerate(_REASON_LABELS)
        ]
        test_split = _DEMO_SPLITS[-1]
        return contract.ModelFile(
            model_version="risk-model-demo",
            trained_at=self._generated_at - timedelta(hours=6),
            description=(
                "Demo risk model: a lexical LightGBM classifier on fictional names. Every number here is "
                "synthetic."
            ),
            tree_count=_DEMO_PARAMETERS.boosting_rounds,
            training_rows=sum(split.rows for split in _DEMO_SPLITS),
            positive_rows=sum(split.phishing_rows for split in _DEMO_SPLITS),
            feature_count=34,
            training_parameters=_DEMO_PARAMETERS,
            metrics=contract.ModelMetrics(
                pr_auc=0.962, roc_auc=0.987, precision_at_100=0.99, recall_at_precision_90=0.88, brier=0.041
            ),
            validation_metrics=contract.ModelMetrics(
                pr_auc=0.966, roc_auc=0.988, precision_at_100=1.0, recall_at_precision_90=0.884, brier=0.039
            ),
            uncalibrated_metrics=contract.ModelMetrics(
                pr_auc=0.964, roc_auc=0.987, precision_at_100=0.99, recall_at_precision_90=0.881, brier=0.056
            ),
            baselines=[
                contract.BaselineMetrics(
                    name="Rules only",
                    metrics=contract.ModelMetrics(
                        pr_auc=0.71,
                        roc_auc=0.83,
                        precision_at_100=0.93,
                        recall_at_precision_90=0.41,
                        brier=0.12,
                    ),
                ),
                contract.BaselineMetrics(
                    name="Logistic regression",
                    metrics=contract.ModelMetrics(
                        pr_auc=0.9,
                        roc_auc=0.95,
                        precision_at_100=0.98,
                        recall_at_precision_90=0.74,
                        brier=0.067,
                    ),
                ),
            ],
            thresholds=contract.Thresholds(high=DEMO_THRESHOLDS.high, medium=DEMO_THRESHOLDS.medium),
            threshold_checks=[
                _demo_threshold_check(
                    "high",
                    threshold=DEMO_THRESHOLDS.high,
                    target_precision=0.9,
                    validation_precision=0.9046,
                    validation_recall=0.8862,
                    true_positives=15_576,
                    false_positives=1_540,
                    test_split=test_split,
                ),
                _demo_threshold_check(
                    "medium",
                    threshold=DEMO_THRESHOLDS.medium,
                    target_precision=0.7,
                    validation_precision=0.7085,
                    validation_recall=0.9431,
                    true_positives=16_638,
                    false_positives=6_470,
                    test_split=test_split,
                ),
            ],
            pr_curve=pr_curve,
            calibration=calibration,
            feature_importance=importance,
            data_sources=[
                contract.DataSourceRows(name="Demo phishing names", license="Synthetic", rows=118_000),
                contract.DataSourceRows(name="Demo legitimate names", license="Synthetic", rows=294_000),
            ],
            source_row_counts=list(_DEMO_SOURCE_ROW_COUNTS),
            conflicting_registrable_domain_names=1_450,
            host_mismatch_count=12,
            split_row_counts=list(_DEMO_SPLITS),
            input_files=[
                contract.InputFile(file_name=f"{name}.txt", sha256=hashlib.sha256(name.encode()).hexdigest())
                for name in ("demo-phishing-names", "demo-legitimate-names")
            ],
            tranco_list_id=None,
        )

    def _pipeline_health(self) -> contract.PipelineHealthFile:
        jobs = [
            contract.JobStatus(
                name=name,
                state=JobState.OK if name != "collect-regulator-warnings" else JobState.FAILED,
                last_started_at=self._generated_at - timedelta(minutes=5 + index),
                last_finished_at=self._generated_at - timedelta(minutes=4 + index),
                duration_seconds=round(self._random.uniform(0.4, 55.0), 1),
                items=self._random.randint(0, 4000),
                message=None if name != "collect-regulator-warnings" else "Source unavailable (HTTP 503)",
            )
            for index, name in enumerate(_JOB_NAMES)
        ]
        checked_at = self._generated_at - timedelta(minutes=12)
        vpn_checks = [
            contract.PreflightCheck(name=name, passed=True, detail=detail)
            for name, detail in (
                ("Tunnel healthy", "Interface up"),
                ("Exit is the VPN", "Mullvad exit, not the home IP"),
                ("DNS through tunnel", "Resolver 127.0.0.1"),
                ("Kill switch", "No egress while the tunnel was stopped"),
                ("LAN and host blocked", "5 of 5 addresses unreachable"),
                ("Containers hardened", "Read-only, no capabilities, non-root"),
            )
        ]
        return contract.PipelineHealthFile(
            generated_at=self._generated_at,
            is_public_copy=False,
            jobs=jobs,
            vpn=contract.VpnStatus(
                status="up",
                exit_city="Montreal",
                exit_country="Canada",
                checked_at=checked_at,
                preflight=contract.PreflightResult(passed=True, checked_at=checked_at, checks=vpn_checks),
            ),
            sandbox=contract.SandboxStatus(
                enabled=True,
                reason=None,
                captures_24h=14,
                preflight=contract.PreflightResult(passed=True, checked_at=checked_at, checks=vpn_checks[:5]),
            ),
            certificate_stream=contract.CertificateStreamStatus(
                connected=True,
                certificates_per_minute=8_664.0,
                bandwidth_mbps=4.3,
                last_certificate_at=self._generated_at - timedelta(seconds=2),
            ),
            storage=contract.StorageStatus(data_bytes=1_843_220_480, disk_free_bytes=41_200_000_000),
            device=contract.DeviceStatus(
                name="Example single-board computer",
                memory_total_bytes=7_990_046_720,
                memory_used_bytes=5_214_031_872,
            ),
        )

    def _manifest(self) -> contract.SiteManifest:
        fetched_at = self._generated_at - timedelta(minutes=20)
        sources = [
            ("phishunt", "Phishunt", "https://phishunt.io/", "CC0", 812),
            ("openphish", "OpenPhish community", "https://openphish.com/", "OpenPhish community terms", 300),
            ("phishtank", "PhishTank", "https://phishtank.org/", "Free with attribution", 1460),
            (
                "phishing_database",
                "Phishing.Database",
                "https://github.com/Phishing-Database/Phishing.Database",
                "MIT",
                5120,
            ),
            (
                "certificate_stream",
                "Certificate Transparency",
                "https://certificate.transparency.dev/",
                "Public logs",
                0,
            ),
            ("osc_rss", "OSC investor warnings", "https://www.osc.ca/", "Public RSS", 24),
        ]
        return contract.SiteManifest(
            schema_version=1,
            dataset_kind="synthetic-demo",
            generated_at=self._generated_at,
            pipeline_version="0.1.0",
            model_version="risk-model-demo",
            files=list(contract.DATA_FILE_NAMES),
            sources=[
                contract.SourceStatus(
                    id=source_id,
                    name=name,
                    url=url,
                    license=license_text,
                    last_fetched_at=fetched_at,
                    last_status=SourceState.OK,
                    item_count=count,
                )
                for source_id, name, url, license_text, count in sources
            ],
        )


def _demo_threshold_check(  # noqa: PLR0913
    level: Literal["high", "medium"],
    *,
    threshold: float,
    target_precision: float,
    validation_precision: float,
    validation_recall: float,
    true_positives: int,
    false_positives: int,
    test_split: contract.SplitRowCounts,
) -> contract.ThresholdCheck:
    return contract.ThresholdCheck(
        level=level,
        threshold=threshold,
        target_precision=target_precision,
        validation_precision=validation_precision,
        validation_recall=validation_recall,
        test_precision=round(true_positives / (true_positives + false_positives), 4),
        test_recall=round(true_positives / test_split.phishing_rows, 4),
        test_confusion_counts=contract.ConfusionCounts(
            true_positives=true_positives,
            false_positives=false_positives,
            false_negatives=test_split.phishing_rows - true_positives,
            true_negatives=test_split.rows - test_split.phishing_rows - false_positives,
        ),
    )


def _count_level(records: list[contract.CandidateRecord], level: RiskLevel) -> int:
    return sum(1 for record in records if record.risk_level is level)


def _registrable_domain_name_counts(
    records: list[contract.CandidateRecord],
) -> contract.RegistrableDomainNameCounts:
    highest_by_name: dict[str | None, contract.CandidateRecord] = {}
    for record in records:
        current = highest_by_name.get(record.registrable_domain_name)
        if current is None or record.risk_score > current.risk_score:
            highest_by_name[record.registrable_domain_name] = record
    highest = list(highest_by_name.values())
    return contract.RegistrableDomainNameCounts(
        registrable_domain_names=len(highest),
        high=_count_level(highest, RiskLevel.HIGH),
        medium=_count_level(highest, RiskLevel.MEDIUM),
        low=_count_level(highest, RiskLevel.LOW),
    )


def _count_outcome(records: list[contract.CandidateRecord], outcome: AssessmentOutcome) -> int:
    return sum(1 for record in records if record.assessment.outcome is outcome)


def _demo_candidate(
    domain_name: DomainName, brand: _DemoBrand, match_kind: MatchKind, matched_text: str, facts: _DemoFacts
) -> Candidate:
    return Candidate(
        domain_name=domain_name,
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=BrandId(brand.brand_id),
            match_kind=match_kind,
            matched_text=matched_text,
            similarity_ratio=1.0,
        ),
        first_seen_at=facts.first_seen_at,
        last_seen_at=facts.last_seen_at,
        sources=frozenset(facts.sources),
        sighting_count=sum(day.count for day in facts.sightings_by_day),
    )


def _demo_record(
    candidate: Candidate, brand: _DemoBrand, facts: _DemoFacts, assessment: contract.AssessmentRecord
) -> contract.CandidateRecord:
    domain_name = candidate.domain_name
    reported_url_count = sum(1 for source in facts.sources if source is not SightingSource.CERTIFICATE_STREAM)
    return contract.CandidateRecord(
        candidate_id=candidate.candidate_id,
        display_domain_name=defang_domain_name(domain_name),
        is_internationalized=domain_name.is_internationalized,
        brand_id=brand.brand_id,
        brand_display_name=brand.display_name,
        match_kind=candidate.lookalike_match.match_kind,
        matched_text=candidate.lookalike_match.matched_text,
        risk_score=facts.risk_score,
        risk_level=DEMO_THRESHOLDS.level_for(facts.risk_score),
        reasons=facts.reasons,
        assessment=assessment,
        first_seen_at=facts.first_seen_at,
        last_seen_at=facts.last_seen_at,
        sources=facts.sources,
        sighting_count=candidate.sighting_count,
        reported_url_count=reported_url_count,
        example_urls=[f"hxxps://{defang_domain_name(domain_name)}/login"][:reported_url_count],
        sightings_by_day=facts.sightings_by_day,
        campaign_id=None,
        registration=facts.registration,
        hosting=facts.hosting,
        certificate=facts.certificate,
        page=facts.page,
        regulator_warning_ids=[],
    )


def _shared_signals(campaigns: Sequence[contract.CampaignRecord]) -> list[SharedSignal]:
    return [
        SharedSignal(
            kind=signal.kind,
            value=signal.value,
            candidate_ids=frozenset(
                CandidateId(candidate_id) for candidate_id in campaign.candidate_ids[: signal.candidate_count]
            ),
        )
        for campaign in campaigns
        for signal in campaign.shared_signals
    ]


def _rescored_campaigns(
    campaigns: Sequence[contract.CampaignRecord],
    record_by_id: dict[str, contract.CandidateRecord],
    thresholds: RiskThresholds,
) -> list[contract.CampaignRecord]:
    rescored: list[contract.CampaignRecord] = []
    for campaign in campaigns:
        max_score = max(record_by_id[candidate_id].risk_score for candidate_id in campaign.candidate_ids)
        rescored.append(
            campaign.model_copy(
                update={"max_risk_score": max_score, "risk_level": thresholds.level_for(max_score)}
            )
        )
    return sorted(rescored, key=lambda campaign: campaign.max_risk_score, reverse=True)


def _demo_destination(
    kind: _DemoDestinationKind, domain_name: DomainName, brand: _DemoBrand
) -> contract.PageDestinationFacts:
    host = (
        DomainName.parse(f"www.{brand.official_domain_name}")
        if kind is PageDestinationKind.BRAND_SITE
        else domain_name
    )
    return contract.PageDestinationFacts(kind=kind, display_host=defang_domain_name(host))


def _demo_page_code(domain_name: DomainName, brand: _DemoBrand) -> contract.PageCodeFacts:
    digest = hashlib.sha256(domain_name.value.encode("ascii")).digest()
    signs = [sign for index, sign in enumerate(PageCodeSign) if digest[index] < DEMO_SIGN_SHARE_OUT_OF_256]
    hosts = DEMO_LOADED_FROM_HOSTS[: digest[10] % (len(DEMO_LOADED_FROM_HOSTS) + 1)]
    loaded_from = [
        contract.PageSiteFacts(
            kind=PageDestinationKind.OTHER_SITE, display_host=defang_domain_name(DomainName(host))
        )
        for host in hosts
    ]
    if digest[11] < DEMO_BRAND_SITE_SHARE_OUT_OF_256:
        brand_site = DomainName(f"www.{brand.official_domain_name}")
        loaded_from.insert(
            0,
            contract.PageSiteFacts(
                kind=PageDestinationKind.BRAND_SITE, display_host=defang_domain_name(brand_site)
            ),
        )
    return contract.PageCodeFacts(
        signs=None if digest[12] < DEMO_UNREAD_HTML_SHARE_OUT_OF_256 else signs,
        loaded_from=loaded_from,
        loaded_from_count=len(loaded_from),
    )


def _page_record(candidate: Candidate, page: contract.PageFacts, generated_at: datetime) -> PageRecord:
    brand_match = page.brand_match
    destination = page.destination
    final_url = (
        None if destination is None else Url.parse(f"https://{destination.display_host.replace('[.]', '.')}/")
    )
    return PageRecord(
        candidate_id=candidate.candidate_id,
        captured_at=page.captured_at or generated_at,
        title=page.title,
        final_url=final_url,
        has_login_form=page.has_login_form,
        form_action_domain_names=frozenset(
            DomainName(target.display_host.replace("[.]", ".")) for target in page.form_targets
        ),
        visual_brand_match=None
        if brand_match is None
        else VisualBrandMatch(
            brand_id=BrandId(brand_match.brand_id), similarity_ratio=brand_match.similarity
        ),
    )


def _by_brand(records: list[contract.CandidateRecord], day_ago: datetime) -> list[contract.BrandCount]:
    counts = [
        contract.BrandCount(
            brand_id=brand.brand_id,
            display_name=brand.display_name,
            candidates=sum(1 for record in records if record.brand_id == brand.brand_id),
            high=sum(
                1
                for record in records
                if record.brand_id == brand.brand_id and record.risk_level is RiskLevel.HIGH
            ),
            new_24h=sum(
                1
                for record in records
                if record.brand_id == brand.brand_id and record.first_seen_at >= day_ago
            ),
        )
        for brand in _BRANDS
    ]
    return sorted(counts, key=lambda count: count.candidates, reverse=True)


def _by_match_kind(records: list[contract.CandidateRecord]) -> list[contract.MatchKindCount]:
    counts = [
        contract.MatchKindCount(
            match_kind=kind, candidates=sum(1 for record in records if record.match_kind is kind)
        )
        for kind in MatchKind
    ]
    return sorted(counts, key=lambda count: count.candidates, reverse=True)


def _by_source(records: list[contract.CandidateRecord]) -> list[contract.SourceCount]:
    counts = [
        contract.SourceCount(
            source=source, candidates=sum(1 for record in records if source in record.sources)
        )
        for source in SightingSource
    ]
    return sorted(counts, key=lambda count: count.candidates, reverse=True)


def _by_tld(records: list[contract.CandidateRecord]) -> list[contract.TldCount]:
    count_by_tld: dict[str, int] = {}
    for record in records:
        tld = record.display_domain_name.rsplit("[.]", 1)[-1]
        count_by_tld[tld] = count_by_tld.get(tld, 0) + 1
    ranked = sorted(count_by_tld.items(), key=lambda item: (-item[1], item[0]))[: contract.MAX_TLDS]
    return [contract.TldCount(tld=tld, candidates=count) for tld, count in ranked]


def _score_histogram(records: list[contract.CandidateRecord]) -> list[contract.ScoreBucket]:
    width = 1.0 / contract.SCORE_BUCKET_COUNT
    buckets: list[contract.ScoreBucket] = []
    for index in range(contract.SCORE_BUCKET_COUNT):
        start, end = round(index * width, 4), round((index + 1) * width, 4)
        is_last = index == contract.SCORE_BUCKET_COUNT - 1
        count = sum(
            1
            for record in records
            if start <= record.risk_score < end or (is_last and record.risk_score == 1.0)
        )
        buckets.append(contract.ScoreBucket(bucket_start=start, bucket_end=end, candidates=count))
    return buckets


def _newest_high(records: list[contract.CandidateRecord]) -> list[contract.CandidateSummary]:
    high = sorted(
        (
            record
            for record in records
            if record.risk_level is RiskLevel.HIGH
            and record.assessment.outcome is not AssessmentOutcome.PROBABLY_LEGITIMATE
        ),
        key=lambda record: record.first_seen_at,
        reverse=True,
    )[: contract.MAX_NEWEST_HIGH]
    return [
        contract.CandidateSummary(
            candidate_id=record.candidate_id,
            display_domain_name=record.display_domain_name,
            brand_id=record.brand_id,
            brand_display_name=record.brand_display_name,
            match_kind=record.match_kind,
            risk_score=record.risk_score,
            risk_level=record.risk_level,
            assessment_outcome=record.assessment.outcome,
            first_seen_at=record.first_seen_at,
        )
        for record in high
    ]


def _graph(
    campaigns: list[contract.CampaignRecord],
    record_by_id: dict[str, contract.CandidateRecord],
    generated_at: datetime,
) -> contract.GraphFile:
    nodes: list[contract.GraphNode] = []
    edges: list[contract.GraphEdge] = []
    columns = 3
    for index, campaign in enumerate(campaigns):
        center_x = -0.66 + 0.66 * (index % columns)
        center_y = 0.66 - 0.66 * (index // columns)
        for signal_index, signal in enumerate(campaign.shared_signals):
            raw_value = signal.value.replace("[.]", ".")
            signal_id = f"signal:{signal.kind}:{hashlib.sha256(raw_value.encode()).hexdigest()[:12]}"
            angle = 6.283 * signal_index / max(1, len(campaign.shared_signals))
            nodes.append(
                contract.GraphNode(
                    id=signal_id,
                    kind="signal",
                    label=signal.value,
                    campaign_id=campaign.campaign_id,
                    risk_level=None,
                    signal_kind=signal.kind,
                    size=3.0,
                    x=round(center_x + 0.06 * math.cos(angle), 4),
                    y=round(center_y + 0.06 * math.sin(angle), 4),
                )
            )
            for candidate_id in campaign.candidate_ids[: signal.candidate_count]:
                edges.append(contract.GraphEdge(source=candidate_id, target=signal_id, kind=signal.kind))
        for member_index, candidate_id in enumerate(campaign.candidate_ids):
            record = record_by_id[candidate_id]
            angle = 6.283 * member_index / len(campaign.candidate_ids)
            nodes.append(
                contract.GraphNode(
                    id=candidate_id,
                    kind="candidate",
                    label=record.display_domain_name,
                    campaign_id=campaign.campaign_id,
                    risk_level=record.risk_level,
                    signal_kind=None,
                    size=round(2.0 + 8.0 * record.risk_score, 2),
                    x=round(center_x + 0.22 * math.cos(angle), 4),
                    y=round(center_y + 0.22 * math.sin(angle), 4),
                )
            )
    return contract.GraphFile(generated_at=generated_at, nodes=nodes, edges=edges)


def _screenshot_png(brand_display_name: str, variant: int) -> bytes:
    width, height = DEMO_SCREENSHOT_SIZE
    image = Image.new("RGB", (width, height), (236, 239, 243))
    draw = ImageDraw.Draw(image)
    header_colors = ((38, 70, 120), (24, 110, 90), (120, 60, 40))
    draw.rectangle((0, 0, width, 56), fill=header_colors[variant % len(header_colors)])
    draw.text((24, 20), brand_display_name, fill=(255, 255, 255))
    draw.rounded_rectangle((170, 100, 470, 330), radius=12, fill=(255, 255, 255), outline=(210, 214, 220))
    draw.text((200, 120), "Sign in", fill=(30, 30, 30))
    for row_top in (160, 210):
        draw.rounded_rectangle((200, row_top, 440, row_top + 34), radius=6, outline=(180, 186, 196), width=2)
    draw.rounded_rectangle((200, 268, 440, 304), radius=6, fill=header_colors[variant % len(header_colors)])
    draw.text((290, 280), "Continue", fill=(255, 255, 255))
    draw.text((24, height - 28), "Synthetic demo screenshot", fill=(120, 126, 136))
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", optimize=True)
    return buffer.getvalue()


def _live_activity_file(
    candidates: Sequence[_DemoCandidate], published_at: datetime
) -> contract.LiveActivityFile:
    live_random = random.Random(_LIVE_SEED)  # noqa: S311
    generated_at = published_at + DEMO_LIVE_DELAY
    sightings = _live_sightings(
        live_random,
        [candidate.candidate for candidate in candidates],
        published_at=published_at,
        generated_at=generated_at,
    )
    record_by_domain_name = {candidate.candidate.domain_name: candidate.record for candidate in candidates}
    activity = LiveActivity(
        generated_at=generated_at,
        stream_minutes=_live_minutes(live_random, sightings, generated_at),
        newest_sightings=tuple(
            replace(
                item, risk_score=_live_risk_score(item, record_by_domain_name.get(item.sighting.domain_name))
            )
            for item in sightings
        ),
    )
    return LiveActivityFileBuilder(brand.brand for brand in _BRANDS).build(activity)


def _live_sightings(
    live_random: random.Random,
    candidates: Sequence[Candidate],
    *,
    published_at: datetime,
    generated_at: datetime,
) -> list[LookalikeSighting]:
    published_names = {candidate.domain_name for candidate in candidates}
    new_matches = iter(match for match in _live_new_matches() if match.domain_name not in published_names)
    streamed = [
        candidate for candidate in candidates if SightingSource.CERTIFICATE_STREAM in candidate.sources
    ]
    sightings: list[LookalikeSighting] = []
    for place, seconds_ago in enumerate(_LIVE_SIGHTING_SECONDS_AGO):
        seen_at = generated_at - timedelta(seconds=seconds_ago)
        used_names = {item.sighting.domain_name for item in sightings}
        match = (
            next(new_matches, None)
            if place in _LIVE_NEW_NAME_PLACES
            else _published_match(live_random, streamed, used_names, seen_at, published_at)
        )
        if match is not None:
            sighting = Sighting(
                domain_name=match.domain_name, source=SightingSource.CERTIFICATE_STREAM, seen_at=seen_at
            )
            sightings.append(LookalikeSighting(sighting=sighting, lookalike_match=match))
    return sightings


def _live_risk_score(
    lookalike_sighting: LookalikeSighting, record: contract.CandidateRecord | None
) -> RiskScore:
    domain_name = lookalike_sighting.sighting.domain_name
    if record is not None:
        value = record.risk_score
        reasons = tuple(
            ScoreReason(feature=reason.feature, label=reason.label, contribution=reason.contribution)
            for reason in record.reasons
        )
    else:
        value, reason_rows = _LIVE_NEW_SCORES[str(domain_name)]
        reasons = tuple(
            ScoreReason(feature=feature, label=label, contribution=contribution)
            for feature, label, contribution in reason_rows
        )
    return RiskScore(
        candidate_id=candidate_id_for(domain_name),
        value=value,
        level=DEMO_THRESHOLDS.level_for(value),
        reasons=reasons,
        model_version=DEMO_MODEL_VERSION,
        scored_at=lookalike_sighting.sighting.seen_at,
    )


def _published_match(
    live_random: random.Random,
    candidates: Sequence[Candidate],
    used_names: set[DomainName],
    seen_at: datetime,
    published_at: datetime,
) -> LookalikeMatch | None:
    choices = [
        candidate
        for candidate in candidates
        if candidate.domain_name not in used_names
        and (seen_at >= published_at or candidate.first_seen_at <= seen_at <= candidate.last_seen_at)
    ]
    return live_random.choice(choices).lookalike_match if choices else None


def _live_new_matches() -> list[LookalikeMatch]:
    return [
        LookalikeMatch(
            domain_name=DomainName.parse(name),
            brand_id=BrandId(brand_id),
            match_kind=match_kind,
            matched_text=matched_text,
            similarity_ratio=1.0,
        )
        for brand_id, match_kind, name, matched_text in _LIVE_NEW_MATCHES
    ]


def _live_minutes(
    live_random: random.Random, sightings: Sequence[LookalikeSighting], generated_at: datetime
) -> tuple[CertificateStreamMinute, ...]:
    candidate_count_by_minute = Counter(minute_start_of(item.sighting.seen_at) for item in sightings)
    for item in sightings:
        certificate_seen_at = item.sighting.seen_at + timedelta(seconds=live_random.randint(4, 50))
        if live_random.random() < _LIVE_PRECERTIFICATE_SHARE and certificate_seen_at <= generated_at:
            candidate_count_by_minute[minute_start_of(certificate_seen_at)] += 1
    current_minute = minute_start_of(generated_at)
    counted_share = (generated_at - current_minute) / ONE_MINUTE
    minutes: list[CertificateStreamMinute] = []
    for place in range(LIVE_MINUTE_COUNT):
        minute_start = current_minute - ONE_MINUTE * (LIVE_MINUTE_COUNT - 1 - place)
        whole_minute_count = (
            _LIVE_CERTIFICATES_PER_MINUTE
            + round(380 * math.sin(place / 9.5))
            + live_random.randint(-240, 240)
        )
        is_current = minute_start == current_minute
        minutes.append(
            CertificateStreamMinute(
                minute_start=minute_start,
                certificate_count=round(whole_minute_count * counted_share)
                if is_current
                else whole_minute_count,
                candidate_certificate_count=candidate_count_by_minute[minute_start],
            )
        )
    return tuple(minutes)


def demo_window_dates(generated_at: datetime = DEMO_GENERATED_AT) -> list[date]:
    """The 30 UTC dates the demo covers, oldest first (for tests)."""
    start = (generated_at - timedelta(days=contract.WINDOW_DAYS - 1)).date()
    return [start + timedelta(days=offset) for offset in range(contract.WINDOW_DAYS)]
