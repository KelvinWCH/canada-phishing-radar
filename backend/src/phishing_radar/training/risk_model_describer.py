import random
from collections import defaultdict
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Final

import numpy as np
from numpy.typing import NDArray
from pydantic import ValidationError

from phishing_radar.brands.models.brand import Brand
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.lightgbm_risk_model import METADATA_FILE_NAME, LightgbmRiskModel
from phishing_radar.scoring.risk_features import RiskFeatures
from phishing_radar.scoring.risk_model_metadata import RiskModelMetadata
from phishing_radar.training.labelled_scores import LabelledScores
from phishing_radar.training.models.segment_kind import SegmentKind
from phishing_radar.training.risk_model_insights import (
    CALIBRATION_BAND_COUNT,
    HISTOGRAM_BIN_COUNT,
    INSIGHTS_SCHEMA_VERSION,
    MAX_SAMPLE_REASONS,
    MIN_LEGITIMATE_ROWS,
    THRESHOLD_SAMPLE_SIZE,
    THRESHOLD_STEP_COUNT,
    RiskModelInsights,
    SiteCalibrationBand,
    SiteSampledName,
    SiteSampleReason,
    SiteSegmentPerformance,
    SiteTestSplitInsights,
    SiteThresholdCounts,
)
from phishing_radar.training.training_example import TrainingExample, TrainingSource
from phishing_radar.training.training_folder import TrainingFolder
from phishing_radar.training.training_set_builder import TrainingSetBuilder, TrainingSplit

LABEL_COUNT_PERCENTILE: Final = 99
_RATIO_DECIMALS: Final = 4
_TWO_LABELS: Final = 2
_THREE_LABELS: Final = 3
_COUNTRY_CODE_LENGTH: Final = 2
_SEGMENT_ORDER: Final = {
    SegmentKind.LABEL_COUNT: ("2", "3", "4+"),
    SegmentKind.TOP_LEVEL_DOMAIN_GROUP: ("com", "ca", "other_country_code", "other_generic"),
    SegmentKind.FREE_HOSTING: ("no", "yes"),
    SegmentKind.PUNYCODE: ("no", "yes"),
    SegmentKind.SOURCE: tuple(source.value for source in TrainingSource),
}


class RiskModelDescriber:
    """Re-scores a trained model's test split and measures what the headline metrics don't show."""

    def __init__(
        self,
        brands: Sequence[Brand],
        risk_features: RiskFeatures,
        public_suffix_list: PublicSuffixList,
        clock: Clock,
        display_name: Callable[[DomainName], str],
    ) -> None:
        self._official_domain_names = frozenset(
            official for brand in brands for official in brand.official_domain_names
        )
        self._risk_features = risk_features
        self._public_suffix_list = public_suffix_list
        self._clock = clock
        self._display_name = display_name

    def describe(self, training_folder: Path, model_folder: Path) -> RiskModelInsights:
        metadata = _read_metadata(model_folder)
        examples = self._read_test_examples(training_folder, metadata)
        model = LightgbmRiskModel(model_folder, self._risk_features, self._clock)
        scores = np.array(
            model.score_domain_names([example.domain_name for example in examples]), dtype=np.float64
        )
        labels = np.array([example.is_phishing for example in examples], dtype=np.bool_)
        label_counts = np.array(
            [self._risk_features.compute(example.domain_name).label_count for example in examples],
            dtype=np.int64,
        )
        high = metadata.thresholds.high
        site = SiteTestSplitInsights(
            model_version=metadata.model_version,
            test_rows=len(examples),
            test_phishing_rows=int(labels.sum()),
            high_threshold=high,
            medium_threshold=metadata.thresholds.medium,
            threshold_sample=self._sample(examples, scores, model, seed=metadata.parameters.seed),
            counts_by_threshold=_count_by_threshold(LabelledScores(labels, scores)),
            calibration_bands=self._calibration_bands(examples, scores, labels),
            segments=self._segments(examples, label_counts, scores, labels, high),
            legitimate_label_count_limit=_label_count_limit(label_counts[~labels]),
            legitimate_histogram=_histogram(scores[~labels]),
            phishing_histogram=_histogram(scores[labels]),
        )
        return RiskModelInsights(
            schema_version=INSIGHTS_SCHEMA_VERSION,
            model_version=metadata.model_version,
            described_at=self._clock.now(),
            input_files=list(metadata.input_files),
            site=site,
        )

    def _read_test_examples(
        self, training_folder: Path, metadata: RiskModelMetadata
    ) -> tuple[TrainingExample, ...]:
        parameters = metadata.parameters
        builder = TrainingSetBuilder(
            self._public_suffix_list,
            self._official_domain_names,
            seed=parameters.seed,
            validation_share=parameters.validation_share,
            test_share=parameters.test_share,
        )
        sources = TrainingFolder(training_folder).read(builder, tranco_row_limit=parameters.tranco_row_limit)
        if list(sources.input_files) != metadata.input_files:
            raise ConfigurationError(
                f"the files in {training_folder} are not the ones {metadata.model_version} was trained on"
            )
        examples = sources.training_set.examples_by_split[TrainingSplit.TEST]
        if len(examples) != _split_rows(metadata, TrainingSplit.TEST):
            raise ConfigurationError(f"the rebuilt test split differs from {metadata.model_version}'s")
        return examples

    def _sample(
        self,
        examples: Sequence[TrainingExample],
        scores: NDArray[np.float64],
        model: LightgbmRiskModel,
        *,
        seed: int,
    ) -> list[SiteSampledName]:
        chosen = sorted(
            _choose_sample(examples, seed=seed),
            key=lambda index: (float(scores[index]), examples[index].domain_name.value),
        )
        return [self._sampled_name(examples[index], float(scores[index]), model) for index in chosen]

    def _sampled_name(
        self, example: TrainingExample, score: float, model: LightgbmRiskModel
    ) -> SiteSampledName:
        breakdown = model.explain(example.domain_name)
        pushes = sorted(
            (reason for reason in breakdown.reasons if round(reason.contribution, _RATIO_DECIMALS) != 0),
            key=lambda reason: (-abs(reason.contribution), reason.feature),
        )
        return SiteSampledName(
            display_domain_name=self._display_name(example.domain_name),
            is_phishing=example.is_phishing,
            source=example.source.value,
            score=round(score, _RATIO_DECIMALS),
            reasons=[
                SiteSampleReason(
                    feature=reason.feature,
                    label=reason.label,
                    contribution=round(reason.contribution, _RATIO_DECIMALS),
                )
                for reason in pushes[:MAX_SAMPLE_REASONS]
            ],
        )

    def _calibration_bands(
        self, examples: Sequence[TrainingExample], scores: NDArray[np.float64], labels: NDArray[np.bool_]
    ) -> list[SiteCalibrationBand]:
        band_indexes = np.minimum(
            (scores * CALIBRATION_BAND_COUNT).astype(np.int64), CALIBRATION_BAND_COUNT - 1
        )
        bands: list[SiteCalibrationBand] = []
        for band in range(CALIBRATION_BAND_COUNT):
            members = np.flatnonzero(band_indexes == band)
            mean_score = float(scores[members].mean()) if len(members) else None
            bands.append(
                SiteCalibrationBand(
                    score_from=band / CALIBRATION_BAND_COUNT,
                    score_to=(band + 1) / CALIBRATION_BAND_COUNT,
                    rows=len(members),
                    phishing_share=_rounded_mean(labels[members]),
                    mean_score=None if mean_score is None else round(mean_score, _RATIO_DECIMALS),
                    example_names=[
                        self._display_name(examples[index].domain_name)
                        for index in _band_examples(members, scores, labels, mean_score)
                    ],
                )
            )
        return bands

    def _segments(
        self,
        examples: Sequence[TrainingExample],
        label_counts: NDArray[np.int64],
        scores: NDArray[np.float64],
        labels: NDArray[np.bool_],
        high: float,
    ) -> list[SiteSegmentPerformance]:
        example_segments = [
            self._segment_names(example, int(label_count))
            for example, label_count in zip(examples, label_counts, strict=True)
        ]
        flagged = scores >= high
        performances: list[SiteSegmentPerformance] = []
        for kind, segments in _SEGMENT_ORDER.items():
            values = np.array([segment_by_kind[kind] for segment_by_kind in example_segments], dtype=np.str_)
            for segment in segments:
                members = values == segment
                if members.any():
                    performances.append(_measure_segment(kind, segment, members, labels, flagged))
        return performances

    def _segment_names(self, example: TrainingExample, label_count: int) -> dict[SegmentKind, str]:
        domain_name = example.domain_name
        top_level_domain = domain_name.labels[-1]
        return {
            SegmentKind.LABEL_COUNT: str(label_count) if label_count <= _THREE_LABELS else "4+",
            SegmentKind.TOP_LEVEL_DOMAIN_GROUP: _top_level_domain_group(top_level_domain),
            SegmentKind.FREE_HOSTING: "yes"
            if self._public_suffix_list.is_private_suffix(domain_name)
            else "no",
            SegmentKind.PUNYCODE: "yes" if domain_name.is_internationalized else "no",
            SegmentKind.SOURCE: example.source.value,
        }


def _read_metadata(model_folder: Path) -> RiskModelMetadata:
    metadata_path = model_folder / METADATA_FILE_NAME
    try:
        return RiskModelMetadata.model_validate_json(metadata_path.read_text(encoding="utf-8"))
    except (OSError, ValidationError) as error:
        raise ConfigurationError(f"cannot read the risk model metadata at {metadata_path}") from error


def _split_rows(metadata: RiskModelMetadata, split: TrainingSplit) -> int:
    rows_by_split = {counts.split: counts.rows for counts in metadata.splits}
    return rows_by_split.get(split.value, -1)


def _choose_sample(examples: Sequence[TrainingExample], *, seed: int) -> list[int]:
    indexes_by_group: defaultdict[tuple[bool, TrainingSource], list[int]] = defaultdict(list)
    for index, example in enumerate(examples):
        indexes_by_group[(example.is_phishing, example.source)].append(index)
    generator = random.Random(seed)  # noqa: S311
    chosen: list[int] = []
    for is_phishing in (True, False):
        indexes_by_source = {
            source: indexes
            for (group_label, source), indexes in sorted(indexes_by_group.items())
            if group_label is is_phishing
        }
        for source, quota in _share_out(THRESHOLD_SAMPLE_SIZE // 2, indexes_by_source).items():
            chosen.extend(generator.sample(indexes_by_source[source], quota))
    return chosen


def _share_out(total: int, indexes_by_source: dict[TrainingSource, list[int]]) -> dict[TrainingSource, int]:
    row_count = sum(len(indexes) for indexes in indexes_by_source.values())
    if row_count == 0:
        return {}
    places = min(total, row_count)
    exact_share_by_source = {
        source: places * len(indexes) / row_count for source, indexes in indexes_by_source.items()
    }
    quota_by_source = {source: int(share) for source, share in exact_share_by_source.items()}
    sources_by_remainder = sorted(
        exact_share_by_source,
        key=lambda source: (-(exact_share_by_source[source] - quota_by_source[source]), source.value),
    )
    for source in sources_by_remainder[: places - sum(quota_by_source.values())]:
        quota_by_source[source] += 1
    return {source: min(quota, len(indexes_by_source[source])) for source, quota in quota_by_source.items()}


def _count_by_threshold(labelled_scores: LabelledScores) -> list[SiteThresholdCounts]:
    counts_by_threshold: list[SiteThresholdCounts] = []
    for step in range(THRESHOLD_STEP_COUNT + 1):
        threshold = round(step / THRESHOLD_STEP_COUNT, 2)
        counts = labelled_scores.count_at_threshold(threshold)
        counts_by_threshold.append(
            SiteThresholdCounts(
                threshold=threshold,
                true_positives=counts.true_positives,
                false_positives=counts.false_positives,
                false_negatives=counts.false_negatives,
                true_negatives=counts.true_negatives,
            )
        )
    return counts_by_threshold


def _band_examples(
    members: NDArray[np.intp],
    scores: NDArray[np.float64],
    labels: NDArray[np.bool_],
    mean_score: float | None,
) -> list[int]:
    if mean_score is None:
        return []
    by_closeness = sorted(members.tolist(), key=lambda index: (abs(float(scores[index]) - mean_score), index))
    phishing = [index for index in by_closeness if labels[index]]
    legitimate = [index for index in by_closeness if not labels[index]]
    if phishing and legitimate:
        return [phishing[0], legitimate[0]]
    return by_closeness[:2]


def _measure_segment(
    kind: SegmentKind,
    segment: str,
    members: NDArray[np.bool_],
    labels: NDArray[np.bool_],
    flagged: NDArray[np.bool_],
) -> SiteSegmentPerformance:
    rows = int(members.sum())
    phishing_rows = int((members & labels).sum())
    legitimate_rows = rows - phishing_rows
    is_measurable = legitimate_rows >= MIN_LEGITIMATE_ROWS
    flagged_rows = int((members & flagged).sum())
    true_positives = int((members & flagged & labels).sum())
    false_positives = flagged_rows - true_positives

    def measured(numerator: int, denominator: int) -> float | None:
        if not is_measurable or denominator == 0:
            return None
        return round(numerator / denominator, _RATIO_DECIMALS)

    return SiteSegmentPerformance(
        kind=kind,
        segment=segment,
        rows=rows,
        phishing_rows=phishing_rows,
        is_measurable=is_measurable,
        precision_at_high=measured(true_positives, flagged_rows),
        recall_at_high=measured(true_positives, phishing_rows),
        false_positive_rate_at_high=measured(false_positives, legitimate_rows),
    )


def _label_count_limit(legitimate_label_counts: NDArray[np.int64]) -> int:
    if not len(legitimate_label_counts):
        return _TWO_LABELS
    return int(np.percentile(legitimate_label_counts, LABEL_COUNT_PERCENTILE, method="higher"))


def _histogram(scores: NDArray[np.float64]) -> list[int]:
    counts, _ = np.histogram(np.clip(scores, 0.0, 1.0), bins=HISTOGRAM_BIN_COUNT, range=(0.0, 1.0))
    return [int(count) for count in counts]


def _rounded_mean(labels: NDArray[np.bool_]) -> float | None:
    return round(float(labels.mean()), _RATIO_DECIMALS) if len(labels) else None


def _top_level_domain_group(top_level_domain: str) -> str:
    if top_level_domain in {"com", "ca"}:
        return top_level_domain
    if len(top_level_domain) == _COUNTRY_CODE_LENGTH:
        return "other_country_code"
    return "other_generic"
