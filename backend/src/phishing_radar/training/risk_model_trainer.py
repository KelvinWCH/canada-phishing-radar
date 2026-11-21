import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Final, Literal

import lightgbm
import numpy as np
from numpy.typing import NDArray
from sklearn.linear_model import LogisticRegression

from phishing_radar.brands.models.brand import Brand
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.lookalikes.top_level_domain_codes import TopLevelDomainCodes
from phishing_radar.scoring.isotonic_calibration import IsotonicCalibration
from phishing_radar.scoring.lightgbm_risk_model import (
    METADATA_FILE_NAME,
    MODEL_FILE_NAME,
    predict_probabilities,
)
from phishing_radar.scoring.models.risk_score import RiskThresholds
from phishing_radar.scoring.risk_features import RiskFeature, RiskFeatures, RiskFeatureValues
from phishing_radar.scoring.risk_model_metadata import (
    METADATA_SCHEMA_VERSION,
    BaselineMetrics,
    CalibrationPoints,
    FeatureEntry,
    FineTuningRecord,
    LiveReviewCheck,
    RiskModelMetadata,
    SiteCalibrationBin,
    SiteConfusionCounts,
    SiteDataSourceRows,
    SiteFeatureImportance,
    SiteModelSummary,
    SitePrPoint,
    SiteThresholdCheck,
    SiteThresholds,
    SplitMetrics,
    SplitRowCounts,
    ThresholdCheck,
    TrainingParameters,
)
from phishing_radar.scoring.rule_based_risk_model import RuleBasedRiskModel
from phishing_radar.training.labelled_scores import LabelledScores, RiskModelMetrics
from phishing_radar.training.training_example import TrainingSource
from phishing_radar.training.training_folder import TrainingFolder, TrainingSources
from phishing_radar.training.training_set_builder import TrainingSet, TrainingSetBuilder, TrainingSplit

TRAINED_RISK_MODEL_VERSION: Final = "risk-model-v1"
HIGH_PRECISION: Final = 0.9
MEDIUM_PRECISION: Final = 0.7
MAX_PR_POINTS: Final = 200
CALIBRATION_BIN_COUNT: Final = 10
MAX_FEATURE_IMPORTANCE: Final = 20
RULES_BASELINE_NAME: Final = "Rules only"
LOGISTIC_REGRESSION_BASELINE_NAME: Final = "Logistic regression"
_LOGGER: Final = logging.getLogger(__name__)
_IMPORTANCE_DECIMALS: Final = 4
_DESCRIPTION: Final = (
    "Lexical LightGBM risk model: scores a domain name from its own text only. Trained on PhiUSIIL and "
    "Tranco (plus feed names when exported)."
)
_SITE_NAME_BY_SOURCE_AND_LABEL: Final = {
    (TrainingSource.PHIUSIIL, True): "PhiUSIIL phishing URLs",
    (TrainingSource.PHIUSIIL, False): "PhiUSIIL legitimate URLs",
    (TrainingSource.TRANCO, False): "Tranco top sites",
    (TrainingSource.PHISHING_FEEDS, True): "Phishing feeds",
}


@dataclass(frozen=True, slots=True, kw_only=True)
class RiskModelTrainingSettings:
    """How to build the training set and train the model."""

    seed: int = 7
    tranco_row_limit: int = 250_000
    num_threads: int = 3
    boosting_rounds: int = 300
    num_leaves: int = 31
    learning_rate: float = 0.05
    min_data_in_leaf: int = 40
    feature_fraction: float = 0.9
    bagging_fraction: float = 0.8
    lambda_l2: float = 1.0
    top_level_domain_min_count: int = 50
    max_top_level_domains: int = 100
    validation_share: float = 0.15
    test_share: float = 0.15


@dataclass(frozen=True, slots=True, kw_only=True)
class RiskModelTrainingReport:
    """What one training run produced, for the command line to print."""

    model_folder: Path
    model_version: str
    model_file_bytes: int
    training_rows: int
    positive_rows: int
    thresholds: RiskThresholds
    metrics: RiskModelMetrics
    metrics_by_baseline: dict[str, RiskModelMetrics] = field(default_factory=dict)
    fine_tuning: FineTuningRecord | None = None

    def describe(self) -> str:
        lines = [
            f"{self.model_version} written to {self.model_folder} ({self.model_file_bytes:,} bytes of trees)",
            f"{self.training_rows:,} rows, {self.positive_rows:,} phishing",
            f"thresholds: HIGH >= {self.thresholds.high:.4f}, MEDIUM >= {self.thresholds.medium:.4f}",
            f"test PR-AUC {self.metrics.pr_auc:.4f}, ROC-AUC {self.metrics.roc_auc:.4f}, "
            f"recall at 90% precision {self.metrics.recall_at_precision_90:.4f}",
        ]
        lines.extend(
            f"baseline {name}: PR-AUC {metrics.pr_auc:.4f}"
            for name, metrics in self.metrics_by_baseline.items()
        )
        if self.fine_tuning is not None:
            lines.extend(_describe_fine_tuning(self.fine_tuning))
        return "\n".join(lines)


def _describe_fine_tuning(record: FineTuningRecord) -> list[str]:
    learned_names = record.reviewed_names - record.left_out_names
    lines = [
        f"fine-tuned from {record.base_model_version} on {learned_names:,} reviewed names "
        f"({record.real_lookalike_names:,} real) and {record.ordinary_names:,} ordinary names, "
        f"replaying {record.replay_rows:,} rows"
    ]
    if record.left_out_names:
        findings = ", ".join(record.parameters.left_out_findings)
        lines.append(
            f"not learned from, but checked: {record.left_out_names:,} reviewed names found {findings}"
        )
    comparisons = [("out of fold", record.out_of_fold)]
    if record.holdout is not None:
        comparisons.append(("holdout", record.holdout))
    for label, comparison in comparisons:
        lines.append(f"{label}: {comparison.held_out}")
        lines.extend(f"  {_describe_check(check)}" for check in (comparison.base, comparison.fine_tuned))
    return lines


def _describe_check(check: LiveReviewCheck) -> str:
    return (
        f"{check.model_version}: {check.names:,} names ({check.real_lookalike_names:,} real), "
        f"PR-AUC {check.pr_auc:.4f}, ROC-AUC {check.roc_auc:.4f}, "
        f"HIGH {_describe_counts(check.high)}, HIGH or MEDIUM {_describe_counts(check.high_or_medium)}"
    )


def _describe_counts(counts: SiteConfusionCounts) -> str:
    flagged = counts.true_positives + counts.false_positives
    real = counts.true_positives + counts.false_negatives
    precision = f"{counts.true_positives / flagged:.0%}" if flagged else "none flagged"
    recall = f"{counts.true_positives / real:.0%}" if real else "no real names"
    return f"precision {precision}, recall {recall}"


@dataclass(frozen=True, slots=True, kw_only=True)
class SplitFeatures:
    """One split's names as the booster reads them: their feature values, labels and matrix."""

    values: tuple[RiskFeatureValues, ...]
    labels: NDArray[np.bool_]
    matrix: NDArray[np.float32]


@dataclass(frozen=True, slots=True, kw_only=True)
class PreparedTrainingSet:
    """A training folder read into its splits, with each split's features computed under ``codes``."""

    sources: TrainingSources
    codes: TopLevelDomainCodes
    features_by_split: dict[TrainingSplit, SplitFeatures]


@dataclass(frozen=True, slots=True, kw_only=True)
class ModelStamp:
    """What a saved model says about itself besides its measurements."""

    model_version: str
    description: str
    extra_data_sources: tuple[SiteDataSourceRows, ...] = ()
    fine_tuning: FineTuningRecord | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class _Evaluation:
    calibration: IsotonicCalibration
    thresholds: RiskThresholds
    validation_scores: LabelledScores
    test_scores: LabelledScores
    raw_test_metrics: RiskModelMetrics
    baselines: tuple[BaselineMetrics, ...]
    feature_importance: list[SiteFeatureImportance]


@dataclass(frozen=True, slots=True, kw_only=True)
class _TrainingRecord:
    """What the metadata records at its top level and the site's summary repeats."""

    trained_at: datetime
    parameters: TrainingParameters
    metrics: SplitMetrics
    raw_metrics: SplitMetrics
    validation_metrics: SplitMetrics
    threshold_checks: tuple[ThresholdCheck, ...]
    splits: tuple[SplitRowCounts, ...]


class RiskModelTrainer:
    """Builds the training set from the files in a training folder, trains, measures and saves the model."""

    def __init__(
        self,
        brands: Sequence[Brand],
        risk_features: RiskFeatures,
        public_suffix_list: PublicSuffixList,
        clock: Clock,
        settings: RiskModelTrainingSettings | None = None,
    ) -> None:
        self._official_domain_names = frozenset(
            official for brand in brands for official in brand.official_domain_names
        )
        self._risk_features = risk_features
        self._public_suffix_list = public_suffix_list
        self._clock = clock
        self._settings = settings or RiskModelTrainingSettings()
        self._rules = RuleBasedRiskModel(risk_features, clock)

    def train(self, training_folder: Path, output_folder: Path) -> RiskModelTrainingReport:
        prepared = self.prepare(training_folder)
        booster = self._train_booster(prepared.features_by_split[TrainingSplit.TRAIN])
        stamp = ModelStamp(model_version=TRAINED_RISK_MODEL_VERSION, description=_DESCRIPTION)
        return self.save(booster, prepared, output_folder, stamp)

    def prepare(self, training_folder: Path, codes: TopLevelDomainCodes | None = None) -> PreparedTrainingSet:
        sources = self._read_sources(training_folder)
        examples_by_split = sources.training_set.examples_by_split
        values_by_split = {
            split: tuple(self._risk_features.compute(example.domain_name) for example in examples)
            for split, examples in examples_by_split.items()
        }
        _LOGGER.info(
            "Computed features for %d names", sum(len(values) for values in values_by_split.values())
        )
        chosen_codes = codes or TopLevelDomainCodes.from_examples(
            (values.top_level_domain for values in values_by_split[TrainingSplit.TRAIN]),
            min_count=self._settings.top_level_domain_min_count,
            max_size=self._settings.max_top_level_domains,
        )
        features_by_split = {
            split: SplitFeatures(
                values=values_by_split[split],
                labels=np.array([example.is_phishing for example in examples], dtype=np.bool_),
                matrix=build_feature_matrix(values_by_split[split], chosen_codes),
            )
            for split, examples in examples_by_split.items()
        }
        return PreparedTrainingSet(sources=sources, codes=chosen_codes, features_by_split=features_by_split)

    def save(
        self,
        booster: lightgbm.Booster,
        prepared: PreparedTrainingSet,
        output_folder: Path,
        stamp: ModelStamp,
    ) -> RiskModelTrainingReport:
        output_folder.mkdir(parents=True, exist_ok=True)
        model_path = output_folder / MODEL_FILE_NAME
        booster.save_model(str(model_path))
        metadata = self._measure(booster, prepared, stamp)
        (output_folder / METADATA_FILE_NAME).write_text(
            metadata.model_dump_json(indent=2) + "\n", encoding="utf-8"
        )
        return _to_report(metadata, output_folder, model_path.stat().st_size)

    def _read_sources(self, training_folder: Path) -> TrainingSources:
        builder = TrainingSetBuilder(
            self._public_suffix_list,
            self._official_domain_names,
            seed=self._settings.seed,
            validation_share=self._settings.validation_share,
            test_share=self._settings.test_share,
        )
        return TrainingFolder(training_folder).read(builder, tranco_row_limit=self._settings.tranco_row_limit)

    def _train_booster(self, train: SplitFeatures) -> lightgbm.Booster:
        settings = self._settings
        parameters: dict[str, str | int | float | bool] = {
            "objective": "binary",
            "learning_rate": settings.learning_rate,
            "num_leaves": settings.num_leaves,
            "min_data_in_leaf": settings.min_data_in_leaf,
            "feature_fraction": settings.feature_fraction,
            "bagging_fraction": settings.bagging_fraction,
            "bagging_freq": 1,
            "lambda_l2": settings.lambda_l2,
            "seed": settings.seed,
            "deterministic": True,
            "force_col_wise": True,
            "num_threads": settings.num_threads,
            "verbose": -1,
        }
        dataset = lightgbm.Dataset(
            train.matrix,
            label=train.labels.astype(np.float64),
            feature_name=[feature.value for feature in RiskFeature],
            categorical_feature=[_TOP_LEVEL_DOMAIN_COLUMN],
            params={"verbose": -1, "seed": settings.seed},
        )
        return lightgbm.train(parameters, dataset, num_boost_round=settings.boosting_rounds)

    def _measure(
        self, booster: lightgbm.Booster, prepared: PreparedTrainingSet, stamp: ModelStamp
    ) -> RiskModelMetadata:
        data_by_split = prepared.features_by_split
        sources = prepared.sources
        evaluation = self._evaluate(booster, data_by_split)
        record = self._record(evaluation, data_by_split)
        training_set = sources.training_set
        return RiskModelMetadata(
            schema_version=METADATA_SCHEMA_VERSION,
            model_version=stamp.model_version,
            trained_at=record.trained_at,
            description=stamp.description,
            features=[FeatureEntry(key=feature.value, label=feature.label) for feature in RiskFeature],
            top_level_domains=list(prepared.codes.top_level_domains),
            calibration=CalibrationPoints(
                raw_scores=list(evaluation.calibration.raw_scores),
                calibrated_scores=list(evaluation.calibration.calibrated_scores),
            ),
            thresholds=_to_site_thresholds(evaluation.thresholds),
            metrics=record.metrics,
            raw_metrics=record.raw_metrics,
            validation_metrics=record.validation_metrics,
            threshold_checks=list(record.threshold_checks),
            baselines=list(evaluation.baselines),
            input_files=list(sources.input_files),
            tranco_list_id=sources.tranco_list_id,
            sources=list(training_set.source_row_counts),
            conflicting_registrable_domain_names=training_set.conflicting_group_count,
            host_mismatch_count=training_set.host_mismatch_count,
            splits=list(record.splits),
            parameters=record.parameters,
            site=_build_site_summary(record, evaluation, sources, stamp, tree_count=booster.num_trees()),
            fine_tuning=stamp.fine_tuning,
        )

    def _record(
        self, evaluation: _Evaluation, data_by_split: dict[TrainingSplit, SplitFeatures]
    ) -> _TrainingRecord:
        return _TrainingRecord(
            trained_at=self._clock.now(),
            parameters=self._parameters(),
            metrics=_to_split_metrics(evaluation.test_scores.measure()),
            raw_metrics=_to_split_metrics(evaluation.raw_test_metrics),
            validation_metrics=_to_split_metrics(evaluation.validation_scores.measure()),
            threshold_checks=tuple(
                _check_thresholds(evaluation.thresholds, evaluation.validation_scores, evaluation.test_scores)
            ),
            splits=tuple(
                SplitRowCounts(split=split.value, rows=len(data.labels), phishing_rows=int(data.labels.sum()))
                for split, data in data_by_split.items()
            ),
        )

    def _evaluate(
        self, booster: lightgbm.Booster, data_by_split: dict[TrainingSplit, SplitFeatures]
    ) -> _Evaluation:
        validation = data_by_split[TrainingSplit.VALIDATION]
        test = data_by_split[TrainingSplit.TEST]
        raw_validation = predict_probabilities(booster, validation.matrix)
        raw_test = predict_probabilities(booster, test.matrix)
        calibration, thresholds = choose_calibration_and_thresholds(raw_validation, validation.labels)
        validation_scores = LabelledScores(validation.labels, calibration.apply(raw_validation))
        return _Evaluation(
            calibration=calibration,
            thresholds=thresholds,
            validation_scores=validation_scores,
            test_scores=LabelledScores(test.labels, calibration.apply(raw_test)),
            raw_test_metrics=LabelledScores(test.labels, raw_test).measure(),
            baselines=self._measure_baselines(data_by_split),
            feature_importance=_measure_feature_importance(booster, test.matrix),
        )

    def _measure_baselines(
        self, data_by_split: dict[TrainingSplit, SplitFeatures]
    ) -> tuple[BaselineMetrics, ...]:
        train = data_by_split[TrainingSplit.TRAIN]
        test = data_by_split[TrainingSplit.TEST]
        rule_scores = np.array(
            [self._rules.compute_rule_score(values) for values in test.values], dtype=np.float64
        )
        regression_scores = _fit_and_score_logistic_regression(train, test, seed=self._settings.seed)
        return (
            BaselineMetrics(
                name=RULES_BASELINE_NAME,
                metrics=_to_split_metrics(LabelledScores(test.labels, rule_scores).measure()),
            ),
            BaselineMetrics(
                name=LOGISTIC_REGRESSION_BASELINE_NAME,
                metrics=_to_split_metrics(LabelledScores(test.labels, regression_scores).measure()),
            ),
        )

    def _parameters(self) -> TrainingParameters:
        settings = self._settings
        return TrainingParameters(
            seed=settings.seed,
            tranco_row_limit=settings.tranco_row_limit,
            num_threads=settings.num_threads,
            boosting_rounds=settings.boosting_rounds,
            num_leaves=settings.num_leaves,
            learning_rate=settings.learning_rate,
            min_data_in_leaf=settings.min_data_in_leaf,
            feature_fraction=settings.feature_fraction,
            bagging_fraction=settings.bagging_fraction,
            lambda_l2=settings.lambda_l2,
            top_level_domain_min_count=settings.top_level_domain_min_count,
            max_top_level_domains=settings.max_top_level_domains,
            validation_share=settings.validation_share,
            test_share=settings.test_share,
        )


_TOP_LEVEL_DOMAIN_COLUMN: Final = list(RiskFeature).index(RiskFeature.TOP_LEVEL_DOMAIN)


def build_feature_matrix(
    values: Sequence[RiskFeatureValues], codes: TopLevelDomainCodes
) -> NDArray[np.float32]:
    """One row per name, in ``RiskFeature`` order, as the booster reads them."""
    matrix = np.array([row.to_row(codes) for row in values], dtype=np.float32)
    return matrix.reshape(len(values), len(RiskFeature))


def choose_calibration_and_thresholds(
    raw_validation_scores: NDArray[np.float64], validation_labels: NDArray[np.bool_]
) -> tuple[IsotonicCalibration, RiskThresholds]:
    """The isotonic calibration and the HIGH and MEDIUM cut-offs a booster's validation scores give it."""
    calibration = IsotonicCalibration.fit(raw_validation_scores, validation_labels)
    validation_scores = LabelledScores(validation_labels, calibration.apply(raw_validation_scores))
    return calibration, _choose_thresholds(validation_scores)


def _choose_thresholds(validation_scores: LabelledScores) -> RiskThresholds:
    high = validation_scores.find_threshold_for_precision(HIGH_PRECISION)
    medium = validation_scores.find_threshold_for_precision(MEDIUM_PRECISION)
    if high is None or medium is None:
        raise ConfigurationError("the model never reaches the precision the HIGH and MEDIUM levels need")
    return RiskThresholds(high=high, medium=medium)


def _check_thresholds(
    thresholds: RiskThresholds, validation_scores: LabelledScores, test_scores: LabelledScores
) -> list[ThresholdCheck]:
    checks: list[ThresholdCheck] = []
    levels: tuple[tuple[Literal["high", "medium"], float, float], ...] = (
        ("high", thresholds.high, HIGH_PRECISION),
        ("medium", thresholds.medium, MEDIUM_PRECISION),
    )
    for level, threshold, target in levels:
        validation_precision, validation_recall = validation_scores.measure_at_threshold(threshold)
        test_precision, test_recall = test_scores.measure_at_threshold(threshold)
        checks.append(
            ThresholdCheck(
                level=level,
                threshold=threshold,
                target_precision=target,
                validation_precision=validation_precision,
                validation_recall=validation_recall,
                test_precision=test_precision,
                test_recall=test_recall,
            )
        )
    return checks


def _fit_and_score_logistic_regression(
    train: SplitFeatures, test: SplitFeatures, *, seed: int
) -> NDArray[np.float64]:
    category_count = max(int(train.matrix[:, _TOP_LEVEL_DOMAIN_COLUMN].max()), 0) + 1
    numeric_columns = [index for index in range(len(RiskFeature)) if index != _TOP_LEVEL_DOMAIN_COLUMN]
    means = train.matrix[:, numeric_columns].mean(axis=0)
    deviations = train.matrix[:, numeric_columns].std(axis=0)
    deviations[deviations == 0] = 1.0

    def encode(data: SplitFeatures) -> NDArray[np.float64]:
        numeric = (data.matrix[:, numeric_columns] - means) / deviations
        codes = np.clip(data.matrix[:, _TOP_LEVEL_DOMAIN_COLUMN].astype(np.int64), 0, category_count - 1)
        one_hot = np.eye(category_count, dtype=np.float32)[codes]
        return np.hstack([numeric, one_hot]).astype(np.float64)

    regression = LogisticRegression(max_iter=2000, random_state=seed)
    regression.fit(encode(train), train.labels)
    probabilities: NDArray[np.float64] = np.asarray(
        regression.predict_proba(encode(test))[:, 1], dtype=np.float64
    )
    return probabilities


def _measure_feature_importance(
    booster: lightgbm.Booster, matrix: NDArray[np.float32]
) -> list[SiteFeatureImportance]:
    contributions = predict_probabilities(booster, matrix, contributions=True)
    mean_abs = np.abs(contributions[:, : len(RiskFeature)]).mean(axis=0)
    ranked = sorted(zip(RiskFeature, mean_abs.tolist(), strict=True), key=lambda pair: pair[1], reverse=True)
    return [
        SiteFeatureImportance(
            feature=feature.value,
            label=feature.label,
            mean_abs_contribution=round(value, _IMPORTANCE_DECIMALS),
        )
        for feature, value in ranked[:MAX_FEATURE_IMPORTANCE]
    ]


def _build_site_summary(
    record: _TrainingRecord,
    evaluation: _Evaluation,
    sources: TrainingSources,
    stamp: ModelStamp,
    *,
    tree_count: int,
) -> SiteModelSummary:
    training_set = sources.training_set
    return SiteModelSummary(
        model_version=stamp.model_version,
        trained_at=record.trained_at,
        description=stamp.description,
        tree_count=tree_count,
        training_rows=sum(split.rows for split in record.splits),
        positive_rows=sum(split.phishing_rows for split in record.splits),
        feature_count=len(RiskFeature),
        training_parameters=record.parameters,
        metrics=record.metrics,
        validation_metrics=record.validation_metrics,
        uncalibrated_metrics=record.raw_metrics,
        baselines=list(evaluation.baselines),
        thresholds=_to_site_thresholds(evaluation.thresholds),
        threshold_checks=_add_confusion_counts(record.threshold_checks, evaluation.test_scores),
        pr_curve=[
            SitePrPoint(recall=point.recall, precision=point.precision)
            for point in evaluation.test_scores.build_pr_curve(MAX_PR_POINTS)
        ],
        calibration=[
            SiteCalibrationBin(predicted=bin_.predicted, observed=bin_.observed, count=bin_.count)
            for bin_ in evaluation.test_scores.build_calibration_bins(CALIBRATION_BIN_COUNT)
        ],
        feature_importance=evaluation.feature_importance,
        data_sources=[*_site_data_sources(training_set), *stamp.extra_data_sources],
        source_row_counts=list(training_set.source_row_counts),
        conflicting_registrable_domain_names=training_set.conflicting_group_count,
        host_mismatch_count=training_set.host_mismatch_count,
        split_row_counts=list(record.splits),
        input_files=list(sources.input_files),
        tranco_list_id=sources.tranco_list_id,
    )


def _add_confusion_counts(
    checks: Sequence[ThresholdCheck], test_scores: LabelledScores
) -> list[SiteThresholdCheck]:
    site_checks: list[SiteThresholdCheck] = []
    for check in checks:
        counts = test_scores.count_at_threshold(check.threshold)
        site_checks.append(
            SiteThresholdCheck(
                level=check.level,
                threshold=check.threshold,
                target_precision=check.target_precision,
                validation_precision=check.validation_precision,
                validation_recall=check.validation_recall,
                test_precision=check.test_precision,
                test_recall=check.test_recall,
                test_confusion_counts=SiteConfusionCounts(
                    true_positives=counts.true_positives,
                    false_positives=counts.false_positives,
                    false_negatives=counts.false_negatives,
                    true_negatives=counts.true_negatives,
                ),
            )
        )
    return site_checks


def _site_data_sources(training_set: TrainingSet) -> list[SiteDataSourceRows]:
    rows: list[SiteDataSourceRows] = []
    for counts in training_set.source_row_counts:
        source = TrainingSource(counts.source)
        for is_phishing, kept in ((True, counts.phishing_rows_kept), (False, counts.legitimate_rows_kept)):
            name = _SITE_NAME_BY_SOURCE_AND_LABEL.get((source, is_phishing))
            if name is not None and kept:
                rows.append(SiteDataSourceRows(name=name, license=source.license, rows=kept))
    return rows


def _to_split_metrics(metrics: RiskModelMetrics) -> SplitMetrics:
    return SplitMetrics(
        pr_auc=metrics.pr_auc,
        roc_auc=metrics.roc_auc,
        precision_at_100=metrics.precision_at_100,
        recall_at_precision_90=metrics.recall_at_precision_90,
        brier=metrics.brier,
    )


def _to_site_thresholds(thresholds: RiskThresholds) -> SiteThresholds:
    return SiteThresholds(high=thresholds.high, medium=thresholds.medium)


def _to_report(
    metadata: RiskModelMetadata, model_folder: Path, model_file_bytes: int
) -> RiskModelTrainingReport:
    def to_metrics(split_metrics: SplitMetrics) -> RiskModelMetrics:
        return RiskModelMetrics(**split_metrics.model_dump())

    return RiskModelTrainingReport(
        model_folder=model_folder,
        model_version=metadata.model_version,
        model_file_bytes=model_file_bytes,
        training_rows=metadata.site.training_rows,
        positive_rows=metadata.site.positive_rows,
        thresholds=RiskThresholds(high=metadata.thresholds.high, medium=metadata.thresholds.medium),
        metrics=to_metrics(metadata.metrics),
        metrics_by_baseline={baseline.name: to_metrics(baseline.metrics) for baseline in metadata.baselines},
        fine_tuning=metadata.fine_tuning,
    )
