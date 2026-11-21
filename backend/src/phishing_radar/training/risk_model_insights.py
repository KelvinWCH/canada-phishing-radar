from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from phishing_radar.scoring.risk_model_metadata import InputFile, Ratio, RowCount, UtcTimestamp
from phishing_radar.training.models.segment_kind import SegmentKind

INSIGHTS_FILE_NAME: Final = "insights.json"
INSIGHTS_SCHEMA_VERSION: Final = 1
THRESHOLD_SAMPLE_SIZE: Final = 400
THRESHOLD_STEP_COUNT: Final = 100
CALIBRATION_BAND_COUNT: Final = 10
HISTOGRAM_BIN_COUNT: Final = 50
MAX_EXAMPLE_NAMES: Final = 2
MAX_SAMPLE_REASONS: Final = 3
MIN_LEGITIMATE_ROWS: Final = 30


class _InsightsModel(BaseModel):
    """Settings shared by the file's models: immutable, strict and no unknown keys (it is our own file)."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")


class SiteSampleReason(_InsightsModel):
    """One feature's push on a sampled name's score, in log-odds, as ``ScoreReasonRecord``."""

    feature: str
    label: str
    contribution: float


class SiteSampledName(_InsightsModel):
    """A test name in the threshold sample: defanged, with its label, source, score and top reasons."""

    display_domain_name: str
    is_phishing: bool
    source: str
    score: Ratio
    reasons: Annotated[list[SiteSampleReason], Field(max_length=MAX_SAMPLE_REASONS)]


class SiteThresholdCounts(_InsightsModel):
    """How flagging every test score at or above ``threshold`` sorts the test split."""

    threshold: Ratio
    true_positives: RowCount
    false_positives: RowCount
    false_negatives: RowCount
    true_negatives: RowCount


class SiteCalibrationBand(_InsightsModel):
    """The test names scored from ``score_from`` up to ``score_to`` (included only for the last band)."""

    score_from: Ratio
    score_to: Ratio
    rows: RowCount
    phishing_share: Ratio | None
    mean_score: Ratio | None
    example_names: Annotated[list[str], Field(max_length=MAX_EXAMPLE_NAMES)]


class SiteSegmentPerformance(_InsightsModel):
    """How the model does at the HIGH threshold on one segment of the test split."""

    kind: SegmentKind
    segment: str
    rows: RowCount
    phishing_rows: RowCount
    is_measurable: bool
    precision_at_high: Ratio | None
    recall_at_high: Ratio | None
    false_positive_rate_at_high: Ratio | None


class SiteTestSplitInsights(_InsightsModel):
    """What the test split shows, as ``TestSplitInsights``: the static part of ``model-insights.json``."""

    model_version: str
    test_rows: RowCount
    test_phishing_rows: RowCount
    high_threshold: Ratio
    medium_threshold: Ratio
    threshold_sample: Annotated[list[SiteSampledName], Field(max_length=THRESHOLD_SAMPLE_SIZE)]
    counts_by_threshold: Annotated[
        list[SiteThresholdCounts],
        Field(min_length=THRESHOLD_STEP_COUNT + 1, max_length=THRESHOLD_STEP_COUNT + 1),
    ]
    calibration_bands: Annotated[
        list[SiteCalibrationBand], Field(min_length=CALIBRATION_BAND_COUNT, max_length=CALIBRATION_BAND_COUNT)
    ]
    segments: list[SiteSegmentPerformance]
    legitimate_label_count_limit: RowCount
    legitimate_histogram: Annotated[
        list[RowCount], Field(min_length=HISTOGRAM_BIN_COUNT, max_length=HISTOGRAM_BIN_COUNT)
    ]
    phishing_histogram: Annotated[
        list[RowCount], Field(min_length=HISTOGRAM_BIN_COUNT, max_length=HISTOGRAM_BIN_COUNT)
    ]


class RiskModelInsights(_InsightsModel):
    """The whole ``insights.json``: which model and inputs it describes, when, and what the site shows."""

    schema_version: Literal[1]
    model_version: str
    described_at: UtcTimestamp
    input_files: list[InputFile]
    site: SiteTestSplitInsights
