from datetime import date, datetime, timedelta
from typing import Annotated, Final, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from phishing_radar.assessments.models.assessment import AssessmentOutcome, AssessmentReasonKind
from phishing_radar.brand_matching.models.match_thresholds import MAX_MARGIN
from phishing_radar.brand_matching.models.resemblance_map import MAX_GRID_SIDE
from phishing_radar.brands.models.brand import BrandCategory
from phishing_radar.campaigns.models.campaign import SignalKind
from phishing_radar.candidates.models.candidate_review import ReviewFinding
from phishing_radar.candidates.models.candidate_timeline import TimelineEventKind
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.certificates.models.live_activity import LIVE_MINUTE_COUNT, MAX_NEWEST_SIGHTINGS
from phishing_radar.common.models.job_run import JobState, SourceState
from phishing_radar.evidence.models.default_page import DefaultPageKind
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.evidence.models.page_destination_kind import PageDestinationKind
from phishing_radar.evidence.models.redirect_step import MAX_REDIRECT_STEPS, RedirectMethod
from phishing_radar.evidence.models.site_builder import SiteBuilder, SiteBuilderClue, SiteBuilderKind
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from phishing_radar.regulators.models.regulator_warning import RegulatorWarningKind
from phishing_radar.scoring.models.combined_score import MAX_PUSH, ScoreSignalKind
from phishing_radar.scoring.models.name_variant import NameEditKind
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.scoring.models.score_breakdown import ContributionScale
from phishing_radar.training.models.segment_kind import SegmentKind

SCHEMA_VERSION: Final = 1
WINDOW_DAYS: Final = 30
SCORE_BUCKET_COUNT: Final = 20
MAX_REASONS: Final = 6
MAX_EXAMPLE_URLS: Final = 3
MAX_FORM_TARGETS: Final = 5
MAX_LOADED_FROM_SITES: Final = 8
MAX_SITE_BUILDERS: Final = 4
MAX_NEWEST_HIGH: Final = 10
MAX_TLDS: Final = 12
MAX_PR_POINTS: Final = 200
MAX_CALIBRATION_BINS: Final = 10
MAX_FEATURE_IMPORTANCE: Final = 20
MAX_ASSESSMENT_REASONS: Final = len(AssessmentReasonKind)
MAX_NAME_VARIANTS: Final = len(NameEditKind)
MAX_THRESHOLD_SAMPLE: Final = 400
THRESHOLD_STEP_COUNT: Final = 100
CALIBRATION_BAND_COUNT: Final = 10
HISTOGRAM_BIN_COUNT: Final = 50
MAX_BAND_EXAMPLES: Final = 2
MAX_SAMPLE_REASONS: Final = 3
MAX_LIVE_REASONS: Final = 3
LEVEL_CHANGE_CELLS: Final = len(RiskLevel) ** 2
MAX_VISUAL_CHECK_BRANDS: Final = 5
SCORE_SIGNAL_KIND_COUNT: Final = len(ScoreSignalKind)

_CANDIDATE_ID_PATTERN: Final = r"^[0-9a-f]{12}$"
_SHA256_PATTERN: Final = r"^[0-9a-f]{64}$"
_HTTPS_LINK_PATTERN: Final = "^https://[^\\s\"'<>\\\\]+$"
_URLSCAN_RESULT_LINK_PATTERN: Final = (
    r"^https://urlscan\.io/result/"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/?$"
)


def _require_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None or moment.utcoffset() != timedelta(0):
        raise ValueError("timestamps must be timezone-aware UTC")
    return moment


type Timestamp = Annotated[datetime, AfterValidator(_require_utc)]

type DateText = date

type Count = Annotated[int, Field(ge=0)]
type Score = Annotated[float, Field(ge=0.0, le=1.0)]
type SignalPush = Annotated[float, Field(ge=-MAX_PUSH, le=MAX_PUSH)]
type CandidateIdText = Annotated[str, Field(pattern=_CANDIDATE_ID_PATTERN)]
type HttpsLinkText = Annotated[str, Field(pattern=_HTTPS_LINK_PATTERN)]
type UrlscanResultLinkText = Annotated[str, Field(pattern=_URLSCAN_RESULT_LINK_PATTERN)]
type Similarity = Annotated[float, Field(ge=-1.0, le=1.0)]
type SimilarityMargin = Annotated[float, Field(ge=0.0, le=MAX_MARGIN)]
type SimilarityDrop = Annotated[float, Field(ge=-MAX_MARGIN, le=MAX_MARGIN)]
type DatasetKind = Literal["live", "synthetic-demo"]


class ContractModel(BaseModel):
    """Settings shared by every contract model: immutable, strict and no unknown fields."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")


class SourceStatus(ContractModel):
    """How one external source is doing."""

    id: str
    name: str
    url: HttpsLinkText
    license: str
    last_fetched_at: Timestamp | None
    last_status: SourceState
    item_count: Count


class SiteManifest(ContractModel):
    """``manifest.json``: what was published, when, and from which sources."""

    schema_version: Literal[1]
    dataset_kind: DatasetKind
    generated_at: Timestamp
    pipeline_version: str
    model_version: str
    files: list[str]
    sources: list[SourceStatus]


class RegistrableDomainNameCounts(ContractModel):
    """The published candidates counted by registrable domain name: its host names are one site."""

    registrable_domain_names: Count
    high: Count
    medium: Count
    low: Count


class OverviewTotals(ContractModel):
    """Headline counts for the overview tiles."""

    candidates: Count
    high: Count
    medium: Count
    low: Count
    phishing_signs: Count
    probably_legitimate: Count
    unclear: Count
    new_24h: Count
    high_24h: Count
    brands_targeted: Count
    campaigns: Count
    reported_urls_24h: Count
    certificates_24h: Count
    by_registrable_domain_name: RegistrableDomainNameCounts | None = None


class DailyCount(ContractModel):
    """One day of the 30-day trend."""

    date: DateText
    candidates: Count
    high: Count
    medium: Count
    low: Count
    reported_urls: Count
    certificates: Count


class BrandCount(ContractModel):
    """Candidates per brand."""

    brand_id: str
    display_name: str
    candidates: Count
    high: Count
    new_24h: Count


class MatchKindCount(ContractModel):
    """Candidates per match kind."""

    match_kind: MatchKind
    candidates: Count


class SourceCount(ContractModel):
    """Candidates per source."""

    source: SightingSource
    candidates: Count


class TldCount(ContractModel):
    """Candidates per top-level domain."""

    tld: str
    candidates: Count


class ScoreBucket(ContractModel):
    """One bar of the score histogram."""

    bucket_start: Score
    bucket_end: Score
    candidates: Count


class CandidateSummary(ContractModel):
    """A short candidate entry for lists."""

    candidate_id: CandidateIdText
    display_domain_name: str
    brand_id: str
    brand_display_name: str
    match_kind: MatchKind
    risk_score: Score
    risk_level: RiskLevel
    assessment_outcome: AssessmentOutcome
    first_seen_at: Timestamp


class OverviewFile(ContractModel):
    """``overview.json``: everything on the overview page."""

    generated_at: Timestamp
    window_days: Literal[30]
    totals: OverviewTotals
    daily: Annotated[list[DailyCount], Field(min_length=WINDOW_DAYS, max_length=WINDOW_DAYS)]
    by_brand: list[BrandCount]
    by_match_kind: list[MatchKindCount]
    by_source: list[SourceCount]
    by_tld: Annotated[list[TldCount], Field(max_length=MAX_TLDS)]
    score_histogram: Annotated[
        list[ScoreBucket], Field(min_length=SCORE_BUCKET_COUNT, max_length=SCORE_BUCKET_COUNT)
    ]
    newest_high: Annotated[list[CandidateSummary], Field(max_length=MAX_NEWEST_HIGH)]


class ScoreReasonRecord(ContractModel):
    """One reason behind a score; a positive contribution raises the risk."""

    feature: str
    label: str
    contribution: float


class AssessmentReasonRecord(ContractModel):
    """One fact behind an assessment, the outcome it points to, and one defanged sentence about it."""

    kind: AssessmentReasonKind
    points_to: AssessmentOutcome
    detail: str


class AssessmentRecord(ContractModel):
    """Rules applied to the evidence we have, not a verdict."""

    outcome: AssessmentOutcome
    reasons: Annotated[list[AssessmentReasonRecord], Field(max_length=MAX_ASSESSMENT_REASONS)]


class ScoreSignalRecord(ContractModel):
    """One fact beyond the name that moved a candidate's score, with one defanged sentence about it."""

    kind: ScoreSignalKind
    push: SignalPush
    detail: str


class CombinedScoreRecord(ContractModel):
    """How a candidate's ``risk_score`` was reached from its name score and the facts beyond its name."""

    name_score: Score
    name_level: RiskLevel
    start_log_odds: float
    signals: Annotated[list[ScoreSignalRecord], Field(max_length=SCORE_SIGNAL_KIND_COUNT)]


class DayCount(ContractModel):
    """A count for one day."""

    date: DateText
    count: Count


class NameSpanRecord(ContractModel):
    """Characters ``start`` to ``end`` (end excluded) of the name's readable form."""

    start: Count
    end: Count


class FeatureContributionRecord(ContractModel):
    """One feature's push in a score breakdown, on the breakdown's scale, and where in the name it is."""

    feature: str
    label: str
    contribution: float
    spans: list[NameSpanRecord]


class ScoreBreakdownRecord(ContractModel):
    """How the model reached ``risk_score``: its base value, every feature's push, then calibration."""

    model_version: str
    scale: ContributionScale
    base_value: float
    raw_value: float
    uncalibrated_score: Score
    score: Score
    contributions: list[FeatureContributionRecord]


class NameVariantRecord(ContractModel):
    """The name after one edit, defanged, and the same model's score for it."""

    edit_kind: NameEditKind
    display_domain_name: str
    risk_score: Score
    risk_level: RiskLevel


class TimelineEventRecord(ContractModel):
    """One dated event about the candidate, from what the stores recorded; nothing is inferred."""

    kind: TimelineEventKind
    occurred_on: DateText
    occurred_at: Timestamp | None
    source: SightingSource | None
    risk_level: RiskLevel | None
    model_version: str | None
    regulator_warning_id: str | None


class RegistrationFacts(ContractModel):
    """When and through whom the domain name was registered."""

    registered_on: DateText | None
    registrar: str | None
    age_days: Count | None


class HostingFacts(ContractModel):
    """Where the site is hosted."""

    asn: int | None
    asn_name: str | None
    country: str | None


class CertificateFacts(ContractModel):
    """The newest certificate seen for the domain name."""

    issuer: str | None
    not_before: Timestamp | None
    san_count: Count | None


class BrandMatchFacts(ContractModel):
    """The brand a screenshot looks like."""

    brand_id: str
    similarity: Score


class PageDestinationFacts(ContractModel):
    """Where the page ended up after any redirects: whose site it is, and its host, defanged."""

    kind: PageDestinationKind
    display_host: str


class PageSiteFacts(ContractModel):
    """A site a captured page's forms send to, or it loaded files from: whose site, and its host, defanged."""

    kind: PageDestinationKind
    display_host: str


class PageCodeFacts(ContractModel):
    """What our sandbox found in the page's code, and the other sites it loaded files from."""

    signs: list[PageCodeSign] | None
    loaded_from: Annotated[list[PageSiteFacts], Field(max_length=MAX_LOADED_FROM_SITES)]
    loaded_from_count: Count


class DefaultPageFacts(ContractModel):
    """A page that stands in for a site and that unrelated sites serve as is, such as a server's own page."""

    kind: DefaultPageKind
    product_name: str | None
    from_screenshot: bool = False


class SiteBuilderFacts(ContractModel):
    """A service or starter project the page shows it was made with, and the clue that shows it best."""

    builder: SiteBuilder
    kind: SiteBuilderKind
    clue: SiteBuilderClue


class RedirectStepFacts(ContractModel):
    """One move on the way from the candidate's address to the captured page."""

    kind: PageDestinationKind
    display_host: str
    method: RedirectMethod
    http_status: Annotated[int, Field(ge=300, le=399)] | None


class PageFacts(ContractModel):
    """What the page showed."""

    title: str | None
    has_login_form: bool | None
    destination: PageDestinationFacts | None
    form_targets: Annotated[list[PageSiteFacts], Field(max_length=MAX_FORM_TARGETS)]
    code: PageCodeFacts | None
    brand_match: BrandMatchFacts | None
    screenshot: str | None
    captured_at: Timestamp | None
    urlscan_result_url: UrlscanResultLinkText | None
    default_page: DefaultPageFacts | None = None
    site_builders: Annotated[list[SiteBuilderFacts], Field(max_length=MAX_SITE_BUILDERS)] = Field(
        default_factory=list
    )
    redirects: Annotated[list[RedirectStepFacts], Field(max_length=MAX_REDIRECT_STEPS)] | None = None


class CandidateRecord(ContractModel):
    """Everything about one suspected lookalike domain name, all values defanged."""

    candidate_id: CandidateIdText
    display_domain_name: str
    is_internationalized: bool
    brand_id: str
    brand_display_name: str
    match_kind: MatchKind
    matched_text: str
    risk_score: Score
    risk_level: RiskLevel
    reasons: Annotated[list[ScoreReasonRecord], Field(max_length=MAX_REASONS)]
    assessment: AssessmentRecord
    first_seen_at: Timestamp
    last_seen_at: Timestamp
    sources: list[SightingSource]
    sighting_count: Count
    reported_url_count: Count
    example_urls: Annotated[list[str], Field(max_length=MAX_EXAMPLE_URLS)]
    sightings_by_day: list[DayCount]
    campaign_id: str | None
    registration: RegistrationFacts | None
    hosting: HostingFacts | None
    certificate: CertificateFacts | None
    page: PageFacts | None
    regulator_warning_ids: list[str]
    combined_score: CombinedScoreRecord | None = None
    registrable_domain_name: str | None = None


class CandidatesFile(ContractModel):
    """``candidates.json``: every candidate, highest score first."""

    generated_at: Timestamp
    candidates: list[CandidateRecord]


class ReferencePageRecord(ContractModel):
    """One of a brand's own pages the brand matcher compares with: what it shows, and its urlscan.io scan."""

    shows: str
    urlscan_result_url: UrlscanResultLinkText


class BrandClosenessRecord(ContractModel):
    """How similar the screenshot is to one brand: to the most similar of that brand's reference pages."""

    brand_id: str
    similarity: Similarity
    reference_page: ReferencePageRecord | None


class MatchThresholdsRecord(ContractModel):
    """The cut-offs a screenshot must clear to look like its closest brand, or its closest default page."""

    min_similarity: Score
    min_margin_over_unbranded: SimilarityMargin
    min_margin_over_next_brand: SimilarityMargin
    min_default_page_similarity: Score | None = None


class DefaultPageClosenessRecord(ContractModel):
    """The default page reference the screenshot is most similar to: what sort of page, whose, how similar."""

    kind: DefaultPageKind
    product_name: str | None
    similarity: Similarity
    is_match: bool


class ResemblanceMapRecord(ContractModel):
    """Which parts of the screenshot its resemblance to the closest brand's page depends on."""

    column_count: Annotated[int, Field(ge=1, le=MAX_GRID_SIDE)]
    row_count: Annotated[int, Field(ge=1, le=MAX_GRID_SIDE)]
    similarity_drops: Annotated[list[SimilarityDrop], Field(max_length=MAX_GRID_SIDE * MAX_GRID_SIDE)]

    @model_validator(mode="after")
    def _has_one_drop_per_cell(self) -> Self:
        if len(self.similarity_drops) != self.column_count * self.row_count:
            raise ValueError("a resemblance map needs one similarity drop per cell")
        return self


class VisualCheckRecord(ContractModel):
    """The brand matcher's newest look at the candidate's sandbox screenshot, the one ``page`` shows."""

    checked_at: Timestamp
    matcher_version: str
    is_match: bool
    brands: Annotated[list[BrandClosenessRecord], Field(min_length=1, max_length=MAX_VISUAL_CHECK_BRANDS)]
    other_brand_count: Count
    unbranded_similarity: Similarity | None
    required_similarity: Annotated[float, Field(ge=0.0, le=1.0 + MAX_MARGIN)]
    thresholds: MatchThresholdsRecord
    resemblance_map: ResemblanceMapRecord | None
    default_page: DefaultPageClosenessRecord | None = None


class CandidateDetailRecord(ContractModel):
    """The candidate page's detail about one candidate."""

    candidate_id: CandidateIdText
    score_breakdown: ScoreBreakdownRecord | None
    name_variants: Annotated[list[NameVariantRecord], Field(max_length=MAX_NAME_VARIANTS)] | None
    timeline: list[TimelineEventRecord]
    visual_check: VisualCheckRecord | None


class CandidateDetailsFile(ContractModel):
    """``candidate-details-<letter>.json``: detail for candidates in ``candidates.json``, in the same order.

    The detail is split into 16 files by the first hex digit of the candidate id, ``a`` for ``0`` up to ``p``
    for ``f`` (``CANDIDATE_DETAILS_FILE_NAMES``), so a candidate page fetches only its own candidate's file.
    The publisher writes and lists all 16, empty ones included, and each holds every candidate whose id
    starts with its digit. The site shows a candidate missing from its file without its detail, as it shows
    every candidate when ``manifest.files`` doesn't list the file (publishes from before it existed).
    """

    generated_at: Timestamp
    candidates: list[CandidateDetailRecord]


CANDIDATE_DETAILS_FILE_NAMES: Final = tuple(
    f"candidate-details-{letter}.json" for letter in "abcdefghijklmnop"
)


class SharedSignal(ContractModel):
    """A value shared by a campaign's candidates; IPs and domains are defanged."""

    kind: SignalKind
    value: str
    candidate_count: Count


class CampaignRecord(ContractModel):
    """A group of related candidates."""

    campaign_id: str
    label: str
    candidate_ids: list[CandidateIdText]
    candidate_count: Count
    brand_ids: list[str]
    max_risk_score: Score
    risk_level: RiskLevel
    first_seen_at: Timestamp
    last_seen_at: Timestamp
    shared_signals: list[SharedSignal]


class CampaignsFile(ContractModel):
    """``campaigns.json``: every campaign, highest score first."""

    generated_at: Timestamp
    campaigns: list[CampaignRecord]


class GraphNode(ContractModel):
    """A candidate or signal node with a precomputed position."""

    id: str
    kind: Literal["candidate", "signal"]
    label: str
    campaign_id: str | None
    risk_level: RiskLevel | None
    signal_kind: SignalKind | None
    size: Annotated[float, Field(ge=1.0, le=10.0)]
    x: float
    y: float


class GraphEdge(ContractModel):
    """A link from a candidate to a signal it shares."""

    source: str
    target: str
    kind: SignalKind


class GraphFile(ContractModel):
    """``graph.json``: the campaign graph with its layout already computed."""

    generated_at: Timestamp
    nodes: list[GraphNode]
    edges: list[GraphEdge]


class BrandRecord(ContractModel):
    """One protected brand and the candidates imitating it."""

    brand_id: str
    display_name: str
    category: BrandCategory
    official_domain_names: list[str]
    candidates: Count
    high: Count
    new_24h: Count
    last_seen_at: Timestamp | None
    daily: Annotated[list[DayCount], Field(min_length=WINDOW_DAYS, max_length=WINDOW_DAYS)]


class BrandsFile(ContractModel):
    """``brands.json``: every brand, most candidates first."""

    generated_at: Timestamp
    brands: list[BrandRecord]


class RegulatorWarningRecord(ContractModel):
    """A regulator's warning."""

    warning_id: str
    regulator: str
    kind: RegulatorWarningKind
    title: str
    published_on: DateText
    url: HttpsLinkText | None
    named_domain_names: list[str]
    candidate_ids: list[CandidateIdText]


class RegulatorWarningsFile(ContractModel):
    """``regulator-warnings.json``: newest first."""

    generated_at: Timestamp
    warnings: list[RegulatorWarningRecord]


class ModelMetrics(ContractModel):
    """How well one model's scores separate phishing from legitimate names on one held-out split."""

    pr_auc: Score
    roc_auc: Score
    precision_at_100: Score
    recall_at_precision_90: Score
    brier: Score


class BaselineMetrics(ContractModel):
    """A simpler model's test metrics, for comparison."""

    name: str
    metrics: ModelMetrics


class Thresholds(ContractModel):
    """Score cut-offs for HIGH and MEDIUM."""

    high: Score
    medium: Score


class ConfusionCounts(ContractModel):
    """How one threshold sorts the test split: names at or above it are flagged."""

    true_positives: Count
    false_positives: Count
    false_negatives: Count
    true_negatives: Count


class ThresholdCheck(ContractModel):
    """A level's threshold, chosen on the validation split, and how it does there and on the test split."""

    level: Literal["high", "medium"]
    threshold: Score
    target_precision: Score
    validation_precision: Score
    validation_recall: Score
    test_precision: Score
    test_recall: Score
    test_confusion_counts: ConfusionCounts


class PrPoint(ContractModel):
    """One point on the precision-recall curve."""

    recall: Score
    precision: Score


class CalibrationPoint(ContractModel):
    """One calibration bin: mean predicted score against the observed phishing rate."""

    predicted: Score
    observed: Score
    count: Count


class FeatureImportance(ContractModel):
    """How much one feature moves scores on average."""

    feature: str
    label: str
    mean_abs_contribution: Annotated[float, Field(ge=0.0)]


class DataSourceRows(ContractModel):
    """How many training rows came from one dataset."""

    name: str
    license: str
    rows: Count


class SourceRowCounts(ContractModel):
    """What happened to one source's rows on the way into the training set, step by step."""

    source: str
    license: str
    rows_read: Count
    ip_hosts_skipped: Count
    unparseable_rows_skipped: Count
    public_suffix_names_skipped: Count
    official_domain_names_dropped: Count
    conflicting_rows_dropped: Count
    duplicate_rows_dropped: Count
    phishing_rows_kept: Count
    legitimate_rows_kept: Count


class SplitRowCounts(ContractModel):
    """How many rows one split holds, and how many of them are phishing."""

    split: Literal["train", "validation", "test"]
    rows: Count
    phishing_rows: Count


class TrainingParameters(ContractModel):
    """The settings the model was trained with, to reproduce it."""

    seed: int
    tranco_row_limit: Count
    num_threads: Count
    boosting_rounds: Count
    num_leaves: Count
    learning_rate: float
    min_data_in_leaf: Count
    feature_fraction: Score
    bagging_fraction: Score
    lambda_l2: float
    top_level_domain_min_count: Count
    max_top_level_domains: Count
    validation_share: Score
    test_share: Score


class InputFile(ContractModel):
    """A training input file and its SHA-256, so anyone can check they have the same data."""

    file_name: str
    sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]


class ModelFile(ContractModel):
    """``model.json``: what the risk model is, how it was trained and how well it does."""

    model_version: str
    trained_at: Timestamp
    description: str
    tree_count: Count
    training_rows: Count
    positive_rows: Count
    feature_count: Count
    training_parameters: TrainingParameters
    metrics: ModelMetrics
    validation_metrics: ModelMetrics
    uncalibrated_metrics: ModelMetrics
    baselines: list[BaselineMetrics]
    thresholds: Thresholds
    threshold_checks: list[ThresholdCheck]
    pr_curve: Annotated[list[PrPoint], Field(max_length=MAX_PR_POINTS)]
    calibration: Annotated[list[CalibrationPoint], Field(max_length=MAX_CALIBRATION_BINS)]
    feature_importance: Annotated[list[FeatureImportance], Field(max_length=MAX_FEATURE_IMPORTANCE)]
    data_sources: list[DataSourceRows]
    source_row_counts: list[SourceRowCounts]
    conflicting_registrable_domain_names: Count
    host_mismatch_count: Count
    split_row_counts: list[SplitRowCounts]
    input_files: list[InputFile]
    tranco_list_id: str | None


class SampledNameRecord(ContractModel):
    """A test-split name in the threshold sample: defanged, with its true label, source and score."""

    display_domain_name: str
    is_phishing: bool
    source: str
    score: Score
    reasons: Annotated[list[ScoreReasonRecord], Field(max_length=MAX_SAMPLE_REASONS)]


class ThresholdCountsRecord(ContractModel):
    """How flagging every test score at or above ``threshold`` sorts the test split."""

    threshold: Score
    true_positives: Count
    false_positives: Count
    false_negatives: Count
    true_negatives: Count


class CalibrationBandRecord(ContractModel):
    """The test names scored from ``score_from`` up to ``score_to`` (the last band includes 1)."""

    score_from: Score
    score_to: Score
    rows: Count
    phishing_share: Score | None
    mean_score: Score | None
    example_names: Annotated[list[str], Field(max_length=MAX_BAND_EXAMPLES)]


class SegmentRecord(ContractModel):
    """How the model does at the HIGH threshold on one segment of the test split."""

    kind: SegmentKind
    segment: str
    rows: Count
    phishing_rows: Count
    is_measurable: bool
    precision_at_high: Score | None
    recall_at_high: Score | None
    false_positive_rate_at_high: Score | None


class TestSplitInsights(ContractModel):
    """What the model's own test split shows beyond the headline metrics, from ``describe-risk-model``."""

    model_version: str
    test_rows: Count
    test_phishing_rows: Count
    high_threshold: Score
    medium_threshold: Score
    threshold_sample: Annotated[list[SampledNameRecord], Field(max_length=MAX_THRESHOLD_SAMPLE)]
    counts_by_threshold: Annotated[
        list[ThresholdCountsRecord],
        Field(min_length=THRESHOLD_STEP_COUNT + 1, max_length=THRESHOLD_STEP_COUNT + 1),
    ]
    calibration_bands: Annotated[
        list[CalibrationBandRecord],
        Field(min_length=CALIBRATION_BAND_COUNT, max_length=CALIBRATION_BAND_COUNT),
    ]
    segments: list[SegmentRecord]
    legitimate_label_count_limit: Count
    legitimate_histogram: Annotated[
        list[Count], Field(min_length=HISTOGRAM_BIN_COUNT, max_length=HISTOGRAM_BIN_COUNT)
    ]
    phishing_histogram: Annotated[
        list[Count], Field(min_length=HISTOGRAM_BIN_COUNT, max_length=HISTOGRAM_BIN_COUNT)
    ]


class LevelChangeRecord(ContractModel):
    """How many live candidates at a name level get another from their registrable domain name alone."""

    risk_level: RiskLevel
    level_without_subdomains: RiskLevel
    candidates: Count


class LiveComparison(ContractModel):
    """How the live certificate-stream candidates compare with the test split, at publish time."""

    window_days: Count
    candidates: Count
    histogram: Annotated[list[Count], Field(min_length=HISTOGRAM_BIN_COUNT, max_length=HISTOGRAM_BIN_COUNT)]
    without_subdomains: Annotated[
        list[LevelChangeRecord], Field(min_length=LEVEL_CHANGE_CELLS, max_length=LEVEL_CHANGE_CELLS)
    ]


class ModelInsightsFile(ContractModel):
    """``model-insights.json``: the scoring model's test-split insights and the live comparison."""

    generated_at: Timestamp
    test_split: TestSplitInsights
    live: LiveComparison


class ScoreSignalSummary(ContractModel):
    """One kind of signal: its push, and how many published candidates show it."""

    kind: ScoreSignalKind
    push: SignalPush
    candidates: Count


class CombinedScoreFile(ContractModel):
    """``combined-score.json``: how the combined score is set up."""

    generated_at: Timestamp
    thresholds: Thresholds
    name_log_odds_limit: Annotated[float, Field(gt=0.0)]
    signals: Annotated[
        list[ScoreSignalSummary],
        Field(min_length=SCORE_SIGNAL_KIND_COUNT, max_length=SCORE_SIGNAL_KIND_COUNT),
    ]


class ReviewVerdictCounts(ContractModel):
    """How many reviewed names, or registrable domain names, got each verdict."""

    real_lookalike: Count
    false_alarm: Count
    undetermined: Count


class ReviewFindingCount(ContractModel):
    """Reviewed names with one finding: what kind of real lookalike or false alarm they were."""

    finding: ReviewFinding
    verdict: Literal["real_lookalike", "false_alarm"]
    names: Count
    registrable_domain_names: Count


class ReviewLevelCount(ContractModel):
    """The reviewed names at one level today, by verdict."""

    risk_level: RiskLevel
    verdicts: ReviewVerdictCounts


class ReviewDay(ContractModel):
    """One day of the 30-day window: published candidates first seen that day, and their reviews."""

    date: DateText
    candidates: Count
    certificate_backfill_candidates: Count
    verdicts: ReviewVerdictCounts


class LiveModelCheck(ContractModel):
    """How one model sorted reviewed names it never trained on: flagging at its own HIGH, or HIGH and MEDIUM.

    The ``by_registrable_domain`` counts take each registrable domain name once.
    """

    model_version: str
    names: Count
    real_lookalike_names: Count
    pr_auc: Score
    roc_auc: Score
    high: ConfusionCounts
    high_or_medium: ConfusionCounts
    registrable_domain_names: Count
    real_lookalike_registrable_domain_names: Count
    high_by_registrable_domain: ConfusionCounts
    high_or_medium_by_registrable_domain: ConfusionCounts


class LiveModelComparison(ContractModel):
    """The base model and the fine-tuned recipe on the same held-out reviewed names."""

    held_out: str
    base: LiveModelCheck
    fine_tuned: LiveModelCheck


class ReviewsFineTuning(ContractModel):
    """How the scoring model was fine-tuned on these reviews, and the checks on reviews it never saw."""

    base_model_version: str
    model_version: str
    reviewed_names: Count
    left_out_names: Count
    left_out_findings: list[ReviewFinding]
    real_lookalike_names: Count
    ordinary_names: Count
    replay_rows: Count
    boosting_rounds: Count
    fold_count: Count
    out_of_fold: LiveModelComparison
    holdout: LiveModelComparison | None


class ReviewsFile(ContractModel):
    """``reviews.json``: the candidates checked by hand, and what the checks say about the scoring model."""

    generated_at: Timestamp
    model_version: str
    reviewers: list[str]
    first_reviewed_on: DateText
    last_reviewed_on: DateText
    names: ReviewVerdictCounts
    registrable_domain_names: ReviewVerdictCounts
    published_names: Count
    findings: list[ReviewFindingCount]
    is_score_combined: bool
    published_levels: Annotated[list[ReviewLevelCount], Field(max_length=len(RiskLevel))]
    name_levels: Annotated[list[ReviewLevelCount], Field(max_length=len(RiskLevel))]
    days: Annotated[list[ReviewDay], Field(min_length=WINDOW_DAYS, max_length=WINDOW_DAYS)]
    fine_tuning: ReviewsFineTuning | None


class JobStatus(ContractModel):
    """The latest run of one pipeline job."""

    name: str
    state: JobState
    last_started_at: Timestamp | None
    last_finished_at: Timestamp | None
    duration_seconds: Annotated[float, Field(ge=0.0)] | None
    items: Count | None
    message: str | None


class PreflightCheck(ContractModel):
    """One safety check."""

    name: str
    passed: bool
    detail: str | None


class PreflightResult(ContractModel):
    """A run of a preflight suite."""

    passed: bool
    checked_at: Timestamp | None
    checks: list[PreflightCheck]


class VpnStatus(ContractModel):
    """The pipeline's VPN tunnel."""

    status: Literal["up", "down", "unknown"]
    exit_city: str | None
    exit_country: str | None
    checked_at: Timestamp | None
    preflight: PreflightResult


class SandboxStatus(ContractModel):
    """The screenshot sandbox; ``reason`` says why it is off."""

    enabled: bool
    reason: str | None
    captures_24h: Count
    preflight: PreflightResult


class CertificateStreamStatus(ContractModel):
    """The live certificate stream."""

    connected: bool
    certificates_per_minute: Annotated[float, Field(ge=0.0)] | None
    bandwidth_mbps: Annotated[float, Field(ge=0.0)] | None
    last_certificate_at: Timestamp | None


class StorageStatus(ContractModel):
    """Disk use."""

    data_bytes: Count
    disk_free_bytes: Count


class DeviceStatus(ContractModel):
    """The machine the pipeline runs on: its name when the settings give one, and its memory in use."""

    name: str | None
    memory_total_bytes: Count
    memory_used_bytes: Count


class PipelineHealthFile(ContractModel):
    """``pipeline-health.json``: jobs, VPN, sandbox, certificate stream, disk and the machine's memory."""

    generated_at: Timestamp
    is_public_copy: bool = False
    jobs: list[JobStatus]
    vpn: VpnStatus
    sandbox: SandboxStatus
    certificate_stream: CertificateStreamStatus
    storage: StorageStatus | None
    device: DeviceStatus | None = None


class MinuteCount(ContractModel):
    """The certificates that arrived in one minute, and how many of them named a candidate."""

    minute_start: Timestamp
    certificates: Count
    candidate_certificates: Count


class LookalikeSightingRecord(ContractModel):
    """A name the lookalike filter just flagged on a new certificate, defanged."""

    candidate_id: CandidateIdText
    display_domain_name: str
    brand_id: str
    brand_display_name: str
    match_kind: MatchKind
    seen_at: Timestamp
    risk_score: Score | None
    risk_level: RiskLevel | None
    reasons: Annotated[list[ScoreReasonRecord], Field(max_length=MAX_LIVE_REASONS)]


class LiveActivityFile(ContractModel):
    """``live.json``: what the certificate stream is doing right now."""

    schema_version: Literal[1]
    generated_at: Timestamp
    finished_minutes: Annotated[list[MinuteCount], Field(max_length=LIVE_MINUTE_COUNT - 1)]
    current_minute: MinuteCount
    newest_sightings: Annotated[list[LookalikeSightingRecord], Field(max_length=MAX_NEWEST_SIGHTINGS)]


FILE_MODEL_BY_NAME: Final[dict[str, type[ContractModel]]] = {
    "manifest.json": SiteManifest,
    "overview.json": OverviewFile,
    "candidates.json": CandidatesFile,
    **dict.fromkeys(CANDIDATE_DETAILS_FILE_NAMES, CandidateDetailsFile),
    "campaigns.json": CampaignsFile,
    "graph.json": GraphFile,
    "brands.json": BrandsFile,
    "regulator-warnings.json": RegulatorWarningsFile,
    "model.json": ModelFile,
    "model-insights.json": ModelInsightsFile,
    "combined-score.json": CombinedScoreFile,
    "reviews.json": ReviewsFile,
    "pipeline-health.json": PipelineHealthFile,
    "live.json": LiveActivityFile,
}

DATA_FILE_NAMES: Final = tuple(name for name in FILE_MODEL_BY_NAME if name != "manifest.json")
