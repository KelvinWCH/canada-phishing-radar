from datetime import datetime, timedelta
from typing import Annotated, Final, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field

from phishing_radar.candidates.models.candidate_review import ReviewFinding

METADATA_SCHEMA_VERSION: Final = 1
MAX_PR_POINTS: Final = 200
MAX_CALIBRATION_BINS: Final = 10
MAX_FEATURE_IMPORTANCE: Final = 20
_SHA256_PATTERN: Final = r"^[0-9a-f]{64}$"


def _require_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None or moment.utcoffset() != timedelta(0):
        raise ValueError("timestamps must be timezone-aware UTC")
    return moment


type UtcTimestamp = Annotated[datetime, AfterValidator(_require_utc)]
type Ratio = Annotated[float, Field(ge=0.0, le=1.0)]
type RowCount = Annotated[int, Field(ge=0)]


class _MetadataModel(BaseModel):
    """Settings shared by the file's models: immutable, strict and no unknown keys (it is our own file)."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")


class SiteThresholds(_MetadataModel):
    """Score cut-offs, as ``Thresholds``."""

    high: Ratio
    medium: Ratio


class SiteConfusionCounts(_MetadataModel):
    """How one threshold sorts the test split, as ``ConfusionCounts``."""

    true_positives: RowCount
    false_positives: RowCount
    false_negatives: RowCount
    true_negatives: RowCount


class SiteThresholdCheck(_MetadataModel):
    """A level's threshold check plus the test split's confusion counts there, as ``ThresholdCheck``."""

    level: Literal["high", "medium"]
    threshold: Ratio
    target_precision: Ratio
    validation_precision: Ratio
    validation_recall: Ratio
    test_precision: Ratio
    test_recall: Ratio
    test_confusion_counts: SiteConfusionCounts


class SitePrPoint(_MetadataModel):
    """One precision-recall point, as ``PrPoint``."""

    recall: Ratio
    precision: Ratio


class SiteCalibrationBin(_MetadataModel):
    """One calibration bin, as ``CalibrationPoint``."""

    predicted: Ratio
    observed: Ratio
    count: RowCount


class SiteFeatureImportance(_MetadataModel):
    """A feature's mean absolute SHAP contribution on the test split, as ``FeatureImportance``."""

    feature: str
    label: str
    mean_abs_contribution: Annotated[float, Field(ge=0.0)]


class SiteDataSourceRows(_MetadataModel):
    """Training rows from one dataset, as ``DataSourceRows``."""

    name: str
    license: str
    rows: RowCount


class FeatureEntry(_MetadataModel):
    """One model column: its stable key and its label for people."""

    key: str
    label: str


class CalibrationPoints(_MetadataModel):
    """Isotonic calibration as points: raw score to calibrated score, interpolated linearly between them."""

    raw_scores: list[Ratio] = Field(min_length=1)
    calibrated_scores: list[Ratio] = Field(min_length=1)


class SplitMetrics(_MetadataModel):
    """Metrics of one model on one split, as ``ModelMetrics`` in the site contract."""

    pr_auc: Ratio
    roc_auc: Ratio
    precision_at_100: Ratio
    recall_at_precision_90: Ratio
    brier: Ratio


class BaselineMetrics(_MetadataModel):
    """A baseline's test metrics."""

    name: str
    metrics: SplitMetrics


class ThresholdCheck(_MetadataModel):
    """A level's threshold, chosen on the validation split, and how it does there and on the test split."""

    level: Literal["high", "medium"]
    threshold: Ratio
    target_precision: Ratio
    validation_precision: Ratio
    validation_recall: Ratio
    test_precision: Ratio
    test_recall: Ratio


class InputFile(_MetadataModel):
    """A training input file and its SHA-256, so anyone can check they have the same data."""

    file_name: str
    sha256: Annotated[str, Field(pattern=_SHA256_PATTERN)]


class SourceRowCounts(_MetadataModel):
    """What happened to one source's rows on the way into the training set."""

    source: str
    license: str
    rows_read: RowCount
    ip_hosts_skipped: RowCount
    unparseable_rows_skipped: RowCount
    public_suffix_names_skipped: RowCount
    official_domain_names_dropped: RowCount
    conflicting_rows_dropped: RowCount
    duplicate_rows_dropped: RowCount
    phishing_rows_kept: RowCount
    legitimate_rows_kept: RowCount


class SplitRowCounts(_MetadataModel):
    """How many rows one split holds."""

    split: Literal["train", "validation", "test"]
    rows: RowCount
    phishing_rows: RowCount


class TrainingParameters(_MetadataModel):
    """The settings the model was trained with, to reproduce it."""

    seed: int
    tranco_row_limit: RowCount
    num_threads: RowCount
    boosting_rounds: RowCount
    num_leaves: RowCount
    learning_rate: float
    min_data_in_leaf: RowCount
    feature_fraction: Ratio
    bagging_fraction: Ratio
    lambda_l2: float
    top_level_domain_min_count: RowCount
    max_top_level_domains: RowCount
    validation_share: Ratio
    test_share: Ratio


class FineTuningParameters(_MetadataModel):
    """The settings a model was fine-tuned with, to reproduce it."""

    seed: int
    num_threads: RowCount
    boosting_rounds: RowCount
    num_leaves: RowCount
    learning_rate: float
    min_data_in_leaf: RowCount
    feature_fraction: Ratio
    bagging_fraction: Ratio
    lambda_l2: float
    replay_row_count: RowCount
    replay_weight: float
    ordinary_name_limit: RowCount
    ordinary_names_per_domain_limit: RowCount | None = None
    fold_count: RowCount
    left_out_findings: list[ReviewFinding]
    max_deep_recall_drop_points: Annotated[float, Field(ge=0.0)] | None = None


class LiveReviewCheck(_MetadataModel):
    """How one model sorted reviewed live candidates it was never trained on."""

    model_version: str
    names: RowCount
    real_lookalike_names: RowCount
    pr_auc: Ratio
    roc_auc: Ratio
    high: SiteConfusionCounts
    high_or_medium: SiteConfusionCounts
    registrable_domain_names: RowCount
    real_lookalike_registrable_domain_names: RowCount
    high_by_registrable_domain: SiteConfusionCounts
    high_or_medium_by_registrable_domain: SiteConfusionCounts


class LiveReviewComparison(_MetadataModel):
    """The base model and the fine-tuning recipe, checked on the same held-out reviewed names."""

    held_out: str
    base: LiveReviewCheck
    fine_tuned: LiveReviewCheck


class FineTuningRecord(_MetadataModel):
    """How a model was fine-tuned from a trained one on reviewed live candidates, and what that changed."""

    base_model_version: str
    parameters: FineTuningParameters
    reviewed_names: RowCount
    left_out_names: RowCount
    real_lookalike_names: RowCount
    undetermined_names_left_out: RowCount
    ordinary_names: RowCount
    replay_rows: RowCount
    out_of_fold: LiveReviewComparison
    holdout: LiveReviewComparison | None


class SiteModelSummary(_MetadataModel):
    """What the site's ``model.json`` shows, as ``ModelFile``; ``metrics`` are the calibrated test metrics."""

    model_version: str
    trained_at: UtcTimestamp
    description: str
    tree_count: RowCount
    training_rows: RowCount
    positive_rows: RowCount
    feature_count: RowCount
    training_parameters: TrainingParameters
    metrics: SplitMetrics
    validation_metrics: SplitMetrics
    uncalibrated_metrics: SplitMetrics
    baselines: list[BaselineMetrics]
    thresholds: SiteThresholds
    threshold_checks: list[SiteThresholdCheck]
    pr_curve: Annotated[list[SitePrPoint], Field(max_length=MAX_PR_POINTS)]
    calibration: Annotated[list[SiteCalibrationBin], Field(max_length=MAX_CALIBRATION_BINS)]
    feature_importance: Annotated[list[SiteFeatureImportance], Field(max_length=MAX_FEATURE_IMPORTANCE)]
    data_sources: list[SiteDataSourceRows]
    source_row_counts: list[SourceRowCounts]
    conflicting_registrable_domain_names: RowCount
    host_mismatch_count: RowCount
    split_row_counts: list[SplitRowCounts]
    input_files: list[InputFile]
    tranco_list_id: str | None


class RiskModelMetadata(_MetadataModel):
    """Everything saved with a trained risk model besides its trees (``model.txt``)."""

    schema_version: Literal[1]
    model_version: str
    trained_at: UtcTimestamp
    description: str
    features: list[FeatureEntry]
    top_level_domains: list[str]
    calibration: CalibrationPoints
    thresholds: SiteThresholds
    metrics: SplitMetrics
    raw_metrics: SplitMetrics
    validation_metrics: SplitMetrics
    threshold_checks: list[ThresholdCheck]
    baselines: list[BaselineMetrics]
    input_files: list[InputFile]
    tranco_list_id: str | None
    sources: list[SourceRowCounts]
    conflicting_registrable_domain_names: RowCount
    host_mismatch_count: RowCount
    splits: list[SplitRowCounts]
    parameters: TrainingParameters
    site: SiteModelSummary
    fine_tuning: FineTuningRecord | None = None
