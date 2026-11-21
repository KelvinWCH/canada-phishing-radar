import dataclasses
import hashlib
import logging
import zlib
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Self

import lightgbm
import numpy as np
from numpy.typing import NDArray
from pydantic import ValidationError
from sklearn.model_selection import GroupKFold

from phishing_radar.brands.models.brand import Brand
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.candidate_review import CandidateReview, ReviewFinding, ReviewVerdict
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.lookalikes.interfaces.lookalike_detector import LookalikeDetector
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.lookalikes.top_level_domain_codes import TopLevelDomainCodes
from phishing_radar.scoring.isotonic_calibration import IsotonicCalibration
from phishing_radar.scoring.lightgbm_risk_model import (
    METADATA_FILE_NAME,
    MODEL_FILE_NAME,
    predict_probabilities,
)
from phishing_radar.scoring.models.risk_score import RiskThresholds
from phishing_radar.scoring.risk_features import RiskFeature, RiskFeatures
from phishing_radar.scoring.risk_model_metadata import (
    FineTuningParameters,
    FineTuningRecord,
    LiveReviewCheck,
    LiveReviewComparison,
    RiskModelMetadata,
    SiteConfusionCounts,
    SiteDataSourceRows,
)
from phishing_radar.training.labelled_scores import LabelledScores
from phishing_radar.training.risk_model_trainer import (
    ModelStamp,
    RiskModelTrainer,
    RiskModelTrainingReport,
    RiskModelTrainingSettings,
    SplitFeatures,
    build_feature_matrix,
    choose_calibration_and_thresholds,
)
from phishing_radar.training.training_set_builder import TrainingSplit

FINE_TUNED_RISK_MODEL_VERSION: Final = "risk-model-v2"
REVIEWED_SOURCE_NAME: Final = "Reviewed live candidates"
REVIEWED_SOURCE_LICENSE: Final = "Phishing Radar's own reviews"
ORDINARY_SOURCE_NAME: Final = "Ordinary certificate names"
ORDINARY_SOURCE_LICENSE: Final = "Certificate Transparency logs (public)"
MIN_FOLD_COUNT: Final = 2
DEEP_LABEL_COUNT: Final = 3

_LOGGER: Final = logging.getLogger(__name__)
_TOP_LEVEL_DOMAIN_COLUMN: Final = list(RiskFeature).index(RiskFeature.TOP_LEVEL_DOMAIN)
_LABEL_COUNT_COLUMN: Final = list(RiskFeature).index(RiskFeature.LABEL_COUNT)
_DEEPEST_LABEL_COUNT_STRATUM: Final = 5

OWNERSHIP_FINDINGS: Final = frozenset(
    {ReviewFinding.BRAND_OWN, ReviewFinding.CATCH_ALL, ReviewFinding.SUPPLIER}
)


@dataclass(frozen=True, slots=True, kw_only=True)
class RiskModelFineTuningSettings:
    """How to fine-tune: the extra trees, the live rows, the replayed training rows and the deep-name gate."""

    seed: int = 7
    num_threads: int = 3
    boosting_rounds: int = 200
    num_leaves: int = 15
    learning_rate: float = 0.05
    min_data_in_leaf: int = 20
    feature_fraction: float = 0.9
    bagging_fraction: float = 0.8
    lambda_l2: float = 1.0
    replay_row_count: int = 120_000
    replay_weight: float = 4.0
    ordinary_name_limit: int = 40_000
    ordinary_names_per_domain_limit: int = 2
    fold_count: int = 5
    left_out_findings: frozenset[ReviewFinding] = OWNERSHIP_FINDINGS
    max_deep_recall_drop_points: float = 5.0

    def __post_init__(self) -> None:
        if any(finding.verdict is not ReviewVerdict.FALSE_ALARM for finding in self.left_out_findings):
            raise InvalidValueError(
                "only false-alarm findings can be left out: real lookalikes are what it must find"
            )
        counts = (
            self.boosting_rounds,
            self.num_leaves,
            self.replay_row_count,
            self.ordinary_name_limit,
            self.ordinary_names_per_domain_limit,
        )
        if (
            min(counts) < 1
            or self.fold_count < MIN_FOLD_COUNT
            or self.replay_weight < 0
            or self.learning_rate <= 0
            or self.max_deep_recall_drop_points < 0
        ):
            raise InvalidValueError("fine-tuning needs rounds, leaves, rows, at least two folds and a gate")


@dataclass(frozen=True, slots=True, kw_only=True)
class LiveTrainingNames:
    """The live names to fine-tune on."""

    reviews: tuple[CandidateReview, ...]
    holdout_reviews: tuple[CandidateReview, ...]
    holdout_description: str
    ordinary_names: tuple[DomainName, ...]

    @classmethod
    def hold_out_backfill(
        cls,
        reviews: Sequence[CandidateReview],
        candidates: Sequence[Candidate],
        ordinary_names: Sequence[DomainName],
    ) -> Self:
        candidate_by_id = {candidate.candidate_id: candidate for candidate in candidates}
        backfilled: list[CandidateReview] = []
        others: list[CandidateReview] = []
        for review in reviews:
            candidate = candidate_by_id.get(review.candidate_id)
            is_backfilled = candidate is not None and candidate.sources == {
                SightingSource.CERTIFICATE_BACKFILL
            }
            (backfilled if is_backfilled else others).append(review)
        first_seen_days = sorted(
            candidate_by_id[review.candidate_id].first_seen_at.date() for review in backfilled
        )
        window = f" ({first_seen_days[0]} to {first_seen_days[-1]})" if first_seen_days else ""
        return cls(
            reviews=tuple(others),
            holdout_reviews=tuple(backfilled),
            holdout_description=(
                f"The reviewed names only the certificate backfill saw{window}, judged by a model "
                "fine-tuned on the other reviews alone"
            ),
            ordinary_names=tuple(ordinary_names),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class _LiveRows:
    """Live names as the booster reads them, with their labels and registrable domain names."""

    matrix: NDArray[np.float32]
    labels: NDArray[np.bool_]
    groups: NDArray[np.int64]
    is_learned: NDArray[np.bool_]

    def take(self, indexes: NDArray[np.int64]) -> "_LiveRows":
        return _LiveRows(
            matrix=self.matrix[indexes],
            labels=self.labels[indexes],
            groups=self.groups[indexes],
            is_learned=self.is_learned[indexes],
        )

    def learned(self) -> "_LiveRows":
        return self.take(np.nonzero(self.is_learned)[0])


@dataclass(frozen=True, slots=True, kw_only=True)
class _BaseModel:
    metadata: RiskModelMetadata
    booster: lightgbm.Booster
    calibration: IsotonicCalibration
    thresholds: RiskThresholds


@dataclass(frozen=True, slots=True, kw_only=True)
class _TrainingRows:
    """Everything a fine-tuned booster trains on besides its base: reviewed, ordinary and replayed rows."""

    reviewed: _LiveRows
    ordinary: _LiveRows
    replay: SplitFeatures


@dataclass(frozen=True, slots=True, kw_only=True)
class _Judged:
    """Calibrated scores and levels for held-out reviewed names."""

    scores: NDArray[np.float64]
    is_high: NDArray[np.bool_]
    is_high_or_medium: NDArray[np.bool_]


@dataclass(frozen=True, slots=True, kw_only=True)
class _DeepNameCheck:
    """How both models sort deep judged names out of fold at ``HIGH``: real lookalikes and false alarms."""

    real_lookalike_names: int
    base_high_real_names: int
    fine_tuned_high_real_names: int
    false_alarm_names: int
    base_high_false_alarm_names: int
    fine_tuned_high_false_alarm_names: int

    def recall_drop_points(self) -> float:
        if not self.real_lookalike_names:
            return 0.0
        lost_names = self.base_high_real_names - self.fine_tuned_high_real_names
        return 100.0 * lost_names / self.real_lookalike_names

    def describe(self) -> str:
        return (
            f"of {self.real_lookalike_names:,} real lookalikes with {DEEP_LABEL_COUNT}+ labels, "
            f"{self.fine_tuned_high_real_names:,} at HIGH against the base model's "
            f"{self.base_high_real_names:,} ({self.recall_drop_points():.1f} points lost); "
            f"of {self.false_alarm_names:,} such false alarms, {self.fine_tuned_high_false_alarm_names:,} "
            f"at HIGH against {self.base_high_false_alarm_names:,}"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class _OutOfFoldCheck:
    comparison: LiveReviewComparison
    deep_names: _DeepNameCheck


class RiskModelFineTuner:
    """Adds trees to a trained risk model, learned from reviewed live candidates and ordinary names."""

    def __init__(  # noqa: PLR0913
        self,
        brands: Sequence[Brand],
        risk_features: RiskFeatures,
        public_suffix_list: PublicSuffixList,
        clock: Clock,
        settings: RiskModelFineTuningSettings | None = None,
        *,
        lookalike_detector: LookalikeDetector | None = None,
    ) -> None:
        self._brands = brands
        self._risk_features = risk_features
        self._public_suffix_list = public_suffix_list
        self._clock = clock
        self._settings = settings or RiskModelFineTuningSettings()
        self._lookalike_detector = lookalike_detector

    def fine_tune(
        self,
        base_model_folder: Path,
        training_folder: Path,
        live_names: LiveTrainingNames,
        output_folder: Path,
    ) -> RiskModelTrainingReport:
        base = _read_base_model(base_model_folder)
        trainer = RiskModelTrainer(
            self._brands,
            self._risk_features,
            self._public_suffix_list,
            self._clock,
            RiskModelTrainingSettings(**base.metadata.parameters.model_dump()),
        )
        codes = TopLevelDomainCodes(base.metadata.top_level_domains)
        prepared = trainer.prepare(training_folder, codes)
        if list(prepared.sources.input_files) != base.metadata.input_files:
            raise ConfigurationError(
                f"the files in {training_folder} are not the ones {base.metadata.model_version} "
                "was trained on"
            )
        reviews = _judged(live_names.reviews)
        holdout_reviews = _judged(live_names.holdout_reviews)
        all_reviewed = self._to_rows([*reviews, *holdout_reviews], codes)
        _require_enough_reviews(all_reviewed.learned(), self._settings.fold_count)
        every_review = [*live_names.reviews, *live_names.holdout_reviews]
        reviewed_names = frozenset(review.domain_name for review in every_review)
        rows = _TrainingRows(
            reviewed=all_reviewed,
            ordinary=self._ordinary_rows(live_names.ordinary_names, reviewed_names, codes),
            replay=self._replay_rows(prepared.features_by_split[TrainingSplit.TRAIN]),
        )
        validation = prepared.features_by_split[TrainingSplit.VALIDATION]
        out_of_fold = self._check_out_of_fold(base, rows, validation)
        self._require_deep_names_kept(out_of_fold.deep_names)
        holdout = self._check_holdout(base, rows, validation, live_names, len(reviews))
        booster = self._train(base.booster, rows)
        stamp = self._stamp(base, rows, live_names, out_of_fold=out_of_fold.comparison, holdout=holdout)
        return trainer.save(booster, prepared, output_folder, stamp)

    def _require_deep_names_kept(self, deep_names: _DeepNameCheck) -> None:
        max_drop_points = self._settings.max_deep_recall_drop_points
        _LOGGER.info("Out of fold, %s", deep_names.describe())
        if deep_names.recall_drop_points() > max_drop_points:
            raise ConfigurationError(
                f"the fine-tuned model loses deep real lookalikes, so it was not saved: out of fold, "
                f"{deep_names.describe()}; at most {max_drop_points:g} points may be lost"
            )

    def _to_rows(self, reviews: Sequence[CandidateReview], codes: TopLevelDomainCodes) -> _LiveRows:
        left_out = self._settings.left_out_findings
        return self._live_rows(
            [review.domain_name for review in reviews],
            np.array([review.verdict is ReviewVerdict.REAL_LOOKALIKE for review in reviews], dtype=np.bool_),
            codes,
            is_learned=np.array([review.finding not in left_out for review in reviews], dtype=np.bool_),
        )

    def _ordinary_rows(
        self,
        domain_names: Sequence[DomainName],
        reviewed_names: frozenset[DomainName],
        codes: TopLevelDomainCodes,
    ) -> _LiveRows:
        settings = self._settings
        names_by_domain: Counter[str] = Counter()
        chosen: list[DomainName] = []
        flagged_count = 0
        for domain_name in sorted(set(domain_names) - reviewed_names, key=self._rank):
            if len(chosen) == settings.ordinary_name_limit:
                break
            registrable = self._registrable(domain_name)
            if names_by_domain[registrable] >= settings.ordinary_names_per_domain_limit:
                continue
            if self._is_flagged(domain_name):
                flagged_count += 1
                continue
            names_by_domain[registrable] += 1
            chosen.append(domain_name)
        _LOGGER.info(
            "Chose %d ordinary names, passing %d the lookalike rules flag now", len(chosen), flagged_count
        )
        return self._live_rows(
            chosen,
            np.zeros(len(chosen), dtype=np.bool_),
            codes,
            is_learned=np.ones(len(chosen), dtype=np.bool_),
        )

    def _live_rows(
        self,
        domain_names: Sequence[DomainName],
        labels: NDArray[np.bool_],
        codes: TopLevelDomainCodes,
        *,
        is_learned: NDArray[np.bool_],
    ) -> _LiveRows:
        values = [self._risk_features.compute(domain_name) for domain_name in domain_names]
        group_by_registrable: dict[str, int] = {}
        groups = [
            group_by_registrable.setdefault(self._registrable(domain_name), len(group_by_registrable))
            for domain_name in domain_names
        ]
        return _LiveRows(
            matrix=build_feature_matrix(values, codes),
            labels=labels,
            groups=np.array(groups, dtype=np.int64),
            is_learned=is_learned,
        )

    def _rank(self, domain_name: DomainName) -> bytes:
        return hashlib.sha256(f"{self._settings.seed}:{domain_name.value}".encode()).digest()

    def _is_flagged(self, domain_name: DomainName) -> bool:
        detector = self._lookalike_detector
        return detector is not None and detector.detect(domain_name) is not None

    def _registrable(self, domain_name: DomainName) -> str:
        registrable = self._public_suffix_list.find_registrable_domain_name(domain_name)
        return (registrable or domain_name).value

    def _replay_rows(self, train: SplitFeatures) -> SplitFeatures:
        generator = np.random.default_rng(self._settings.seed)
        size = min(self._settings.replay_row_count, len(train.labels))
        indexes = np.sort(generator.choice(len(train.labels), size=size, replace=False))
        return SplitFeatures(
            values=tuple(train.values[int(index)] for index in indexes),
            labels=train.labels[indexes],
            matrix=train.matrix[indexes],
        )

    def _check_out_of_fold(
        self, base: _BaseModel, rows: _TrainingRows, validation: SplitFeatures
    ) -> _OutOfFoldCheck:
        reviewed = rows.reviewed
        fold_count = self._settings.fold_count
        scores = np.zeros(len(reviewed.labels), dtype=np.float64)
        is_high = np.zeros(len(reviewed.labels), dtype=np.bool_)
        is_high_or_medium = np.zeros(len(reviewed.labels), dtype=np.bool_)
        ordinary_folds = _hash_folds(rows.ordinary.groups, fold_count)
        for fold, (train_indexes, held_out_indexes) in enumerate(_group_folds(reviewed.groups, fold_count)):
            fold_rows = dataclasses.replace(
                rows,
                reviewed=reviewed.take(train_indexes),
                ordinary=rows.ordinary.take(np.nonzero(ordinary_folds != fold)[0]),
            )
            judged = self._judge(
                self._train(base.booster, fold_rows), validation, reviewed.take(held_out_indexes)
            )
            scores[held_out_indexes] = judged.scores
            is_high[held_out_indexes] = judged.is_high
            is_high_or_medium[held_out_indexes] = judged.is_high_or_medium
            _LOGGER.info("Fine-tuning fold %d of %d checked", fold + 1, fold_count)
        held_out = (
            f"Every reviewed name, judged by a model fine-tuned without its registrable domain name "
            f"({fold_count} folds of registrable domain names)"
        )
        base_judged = _judge_base(base, reviewed)
        comparison = LiveReviewComparison(
            held_out=held_out,
            base=_build_check(base.metadata.model_version, base_judged, reviewed),
            fine_tuned=_build_check(
                FINE_TUNED_RISK_MODEL_VERSION,
                _Judged(scores=scores, is_high=is_high, is_high_or_medium=is_high_or_medium),
                reviewed,
            ),
        )
        return _OutOfFoldCheck(
            comparison=comparison,
            deep_names=_check_deep_names(reviewed, base_is_high=base_judged.is_high, is_high=is_high),
        )

    def _check_holdout(
        self,
        base: _BaseModel,
        rows: _TrainingRows,
        validation: SplitFeatures,
        live_names: LiveTrainingNames,
        review_count: int,
    ) -> LiveReviewComparison | None:
        held_out = rows.reviewed.take(np.arange(review_count, len(rows.reviewed.labels), dtype=np.int64))
        is_outside_holdout = ~np.isin(rows.reviewed.groups[:review_count], held_out.groups)
        reviewed = rows.reviewed.take(np.nonzero(is_outside_holdout)[0].astype(np.int64))
        if not _has_both_labels(held_out.labels) or not _has_both_labels(reviewed.learned().labels):
            return None
        booster = self._train(base.booster, dataclasses.replace(rows, reviewed=reviewed))
        return LiveReviewComparison(
            held_out=live_names.holdout_description,
            base=_build_check(base.metadata.model_version, _judge_base(base, held_out), held_out),
            fine_tuned=_build_check(
                FINE_TUNED_RISK_MODEL_VERSION, self._judge(booster, validation, held_out), held_out
            ),
        )

    def _judge(self, booster: lightgbm.Booster, validation: SplitFeatures, held_out: _LiveRows) -> _Judged:
        raw_validation = predict_probabilities(booster, validation.matrix)
        calibration, thresholds = choose_calibration_and_thresholds(raw_validation, validation.labels)
        return _judge_with(calibration, thresholds, predict_probabilities(booster, held_out.matrix))

    def _train(self, base_booster: lightgbm.Booster, rows: _TrainingRows) -> lightgbm.Booster:
        settings = self._settings
        reviewed = rows.reviewed.learned()
        review_weights = weigh_reviewed_names(
            reviewed.groups, reviewed.labels, reviewed.matrix[:, _LABEL_COUNT_COLUMN]
        )
        ordinary_weights = match_label_count_shares(
            _domain_weights(rows.ordinary.groups),
            rows.ordinary.matrix[:, _LABEL_COUNT_COLUMN],
            target_weights=review_weights[reviewed.labels],
            target_label_counts=reviewed.matrix[reviewed.labels, _LABEL_COUNT_COLUMN],
            total=float(review_weights.sum()),
        )
        live_total = review_weights.sum() + ordinary_weights.sum()
        replay_count = len(rows.replay.labels)
        replay_weights = np.full(replay_count, live_total * settings.replay_weight / max(replay_count, 1))
        dataset = lightgbm.Dataset(
            np.vstack([reviewed.matrix, rows.ordinary.matrix, rows.replay.matrix]),
            label=np.concatenate([reviewed.labels, rows.ordinary.labels, rows.replay.labels]).astype(
                np.float64
            ),
            weight=np.concatenate([review_weights, ordinary_weights, replay_weights]),
            feature_name=[feature.value for feature in RiskFeature],
            categorical_feature=[_TOP_LEVEL_DOMAIN_COLUMN],
            params={"verbose": -1, "seed": settings.seed},
        )
        return lightgbm.train(
            self._booster_parameters(),
            dataset,
            num_boost_round=settings.boosting_rounds,
            init_model=base_booster,
            keep_training_booster=True,
        )

    def _booster_parameters(self) -> dict[str, str | int | float | bool]:
        settings = self._settings
        return {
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

    def _stamp(
        self,
        base: _BaseModel,
        rows: _TrainingRows,
        live_names: LiveTrainingNames,
        *,
        out_of_fold: LiveReviewComparison,
        holdout: LiveReviewComparison | None,
    ) -> ModelStamp:
        reviewed_count = len(rows.reviewed.labels)
        learned_count = int(rows.reviewed.is_learned.sum())
        real_count = int(rows.reviewed.labels.sum())
        ordinary_count = len(rows.ordinary.labels)
        judged_count = len(_judged(live_names.reviews)) + len(_judged(live_names.holdout_reviews))
        base_version = base.metadata.model_version
        settings = self._settings
        return ModelStamp(
            model_version=FINE_TUNED_RISK_MODEL_VERSION,
            description=(
                f"{base_version} fine-tuned on {learned_count:,} hand-reviewed live candidates "
                f"({real_count:,} real lookalikes) and {ordinary_count:,} ordinary certificate names, "
                f"replaying {len(rows.replay.labels):,} rows of its own training set; "
                "see docs/models/risk-model.md."
            ),
            extra_data_sources=(
                SiteDataSourceRows(
                    name=REVIEWED_SOURCE_NAME, license=REVIEWED_SOURCE_LICENSE, rows=learned_count
                ),
                SiteDataSourceRows(
                    name=ORDINARY_SOURCE_NAME, license=ORDINARY_SOURCE_LICENSE, rows=ordinary_count
                ),
            ),
            fine_tuning=FineTuningRecord(
                base_model_version=base_version,
                parameters=FineTuningParameters(
                    **{
                        name: getattr(settings, name)
                        for name in FineTuningParameters.model_fields
                        if name != "left_out_findings"
                    },
                    left_out_findings=sorted(settings.left_out_findings),
                ),
                reviewed_names=reviewed_count,
                left_out_names=reviewed_count - learned_count,
                real_lookalike_names=real_count,
                undetermined_names_left_out=len(live_names.reviews)
                + len(live_names.holdout_reviews)
                - judged_count,
                ordinary_names=ordinary_count,
                replay_rows=len(rows.replay.labels),
                out_of_fold=out_of_fold,
                holdout=holdout,
            ),
        )


def _read_base_model(model_folder: Path) -> _BaseModel:
    metadata_path = model_folder / METADATA_FILE_NAME
    try:
        metadata = RiskModelMetadata.model_validate_json(metadata_path.read_text(encoding="utf-8"))
        booster = lightgbm.Booster(model_file=model_folder / MODEL_FILE_NAME)
    except (OSError, ValidationError, lightgbm.basic.LightGBMError) as error:
        raise ConfigurationError(f"cannot read the base risk model in {model_folder}") from error
    return _BaseModel(
        metadata=metadata,
        booster=booster,
        calibration=IsotonicCalibration.from_points(
            metadata.calibration.raw_scores, metadata.calibration.calibrated_scores
        ),
        thresholds=RiskThresholds(high=metadata.thresholds.high, medium=metadata.thresholds.medium),
    )


def _judged(reviews: Sequence[CandidateReview]) -> list[CandidateReview]:
    return [review for review in reviews if review.verdict is not ReviewVerdict.UNDETERMINED]


def _judge_base(base: _BaseModel, held_out: _LiveRows) -> _Judged:
    return _judge_with(
        base.calibration, base.thresholds, predict_probabilities(base.booster, held_out.matrix)
    )


def _judge_with(
    calibration: IsotonicCalibration, thresholds: RiskThresholds, raw_scores: NDArray[np.float64]
) -> _Judged:
    scores = calibration.apply(raw_scores)
    return _Judged(
        scores=scores, is_high=scores >= thresholds.high, is_high_or_medium=scores >= thresholds.medium
    )


def _build_check(model_version: str, judged: _Judged, held_out: _LiveRows) -> LiveReviewCheck:
    metrics = LabelledScores(held_out.labels, judged.scores).measure()
    domain_labels = _any_by_group(held_out.labels, held_out.groups)
    return LiveReviewCheck(
        model_version=model_version,
        names=len(held_out.labels),
        real_lookalike_names=int(held_out.labels.sum()),
        pr_auc=metrics.pr_auc,
        roc_auc=metrics.roc_auc,
        high=_count(judged.is_high, held_out.labels),
        high_or_medium=_count(judged.is_high_or_medium, held_out.labels),
        registrable_domain_names=len(domain_labels),
        real_lookalike_registrable_domain_names=int(domain_labels.sum()),
        high_by_registrable_domain=_count(_any_by_group(judged.is_high, held_out.groups), domain_labels),
        high_or_medium_by_registrable_domain=_count(
            _any_by_group(judged.is_high_or_medium, held_out.groups), domain_labels
        ),
    )


def _count(flagged: NDArray[np.bool_], labels: NDArray[np.bool_]) -> SiteConfusionCounts:
    return SiteConfusionCounts(
        true_positives=int((flagged & labels).sum()),
        false_positives=int((flagged & ~labels).sum()),
        false_negatives=int((~flagged & labels).sum()),
        true_negatives=int((~flagged & ~labels).sum()),
    )


def _any_by_group(values: NDArray[np.bool_], groups: NDArray[np.int64]) -> NDArray[np.bool_]:
    unique_groups, first_indexes = np.unique(groups, return_index=True)
    ordered = unique_groups[np.argsort(first_indexes)]
    position = {int(group): index for index, group in enumerate(ordered)}
    result = np.zeros(len(ordered), dtype=np.bool_)
    for group, value in zip(groups.tolist(), values.tolist(), strict=True):
        if value:
            result[position[group]] = True
    return result


def _domain_weights(groups: NDArray[np.int64]) -> NDArray[np.float64]:
    if not len(groups):
        return np.zeros(0, dtype=np.float64)
    _, inverse, counts = np.unique(groups, return_inverse=True, return_counts=True)
    return np.asarray(1.0 / counts[inverse], dtype=np.float64)


def weigh_reviewed_names(
    groups: NDArray[np.int64], labels: NDArray[np.bool_], label_counts: NDArray[np.float32]
) -> NDArray[np.float64]:
    """Weigh each registrable domain name once, and share false alarms by label count as the real ones are."""
    weights = _domain_weights(groups)
    is_false_alarm = ~labels
    weights[is_false_alarm] = match_label_count_shares(
        weights[is_false_alarm],
        label_counts[is_false_alarm],
        target_weights=weights[labels],
        target_label_counts=label_counts[labels],
        total=float(weights[is_false_alarm].sum()),
    )
    return weights


def match_label_count_shares(
    weights: NDArray[np.float64],
    label_counts: NDArray[np.float32],
    *,
    target_weights: NDArray[np.float64],
    target_label_counts: NDArray[np.float32],
    total: float,
) -> NDArray[np.float64]:
    """Rescale ``weights`` to add up to at most ``total``, shared by label count as the target's weights are.

    Label counts are taken in strata of 2 or fewer, 3, 4, and 5 or more. Within a stratum the rows keep their
    weights relative to each other; a stratum the target lacks gets no weight, and the share of a stratum
    the rows lack is left out, so the result can add up to less than ``total``. Without any target weight,
    the weights are only rescaled to ``total``.
    """
    target_total = float(target_weights.sum())
    if target_total <= 0:
        return weights * (total / max(float(weights.sum()), 1e-12))
    strata = _label_count_strata(label_counts)
    target_strata = _label_count_strata(target_label_counts)
    matched = np.zeros(len(weights), dtype=np.float64)
    for stratum in np.unique(strata).tolist():
        is_in_stratum = strata == stratum
        stratum_total = float(weights[is_in_stratum].sum())
        if stratum_total > 0:
            target_share = float(target_weights[target_strata == stratum].sum()) / target_total
            matched[is_in_stratum] = weights[is_in_stratum] * (total * target_share / stratum_total)
    return matched


def _label_count_strata(label_counts: NDArray[np.float32]) -> NDArray[np.int64]:
    return np.minimum(label_counts.astype(np.int64), _DEEPEST_LABEL_COUNT_STRATUM)


def _check_deep_names(
    reviewed: _LiveRows, *, base_is_high: NDArray[np.bool_], is_high: NDArray[np.bool_]
) -> _DeepNameCheck:
    is_deep = reviewed.matrix[:, _LABEL_COUNT_COLUMN] >= DEEP_LABEL_COUNT
    is_real = is_deep & reviewed.labels
    is_false_alarm = is_deep & ~reviewed.labels
    return _DeepNameCheck(
        real_lookalike_names=int(is_real.sum()),
        base_high_real_names=int((base_is_high & is_real).sum()),
        fine_tuned_high_real_names=int((is_high & is_real).sum()),
        false_alarm_names=int(is_false_alarm.sum()),
        base_high_false_alarm_names=int((base_is_high & is_false_alarm).sum()),
        fine_tuned_high_false_alarm_names=int((is_high & is_false_alarm).sum()),
    )


def _group_folds(
    groups: NDArray[np.int64], fold_count: int
) -> list[tuple[NDArray[np.int64], NDArray[np.int64]]]:
    splitter = GroupKFold(n_splits=fold_count)
    return [
        (np.asarray(train, dtype=np.int64), np.asarray(held_out, dtype=np.int64))
        for train, held_out in splitter.split(np.zeros(len(groups)), groups=groups)
    ]


def _hash_folds(groups: NDArray[np.int64], fold_count: int) -> NDArray[np.int64]:
    return np.array(
        [zlib.crc32(str(group).encode()) % fold_count for group in groups.tolist()], dtype=np.int64
    )


def _require_enough_reviews(reviewed: _LiveRows, fold_count: int) -> None:
    if not _has_both_labels(reviewed.labels):
        raise ConfigurationError("fine-tuning needs reviewed real lookalikes and reviewed false alarms")
    if len(np.unique(reviewed.groups)) < fold_count:
        raise ConfigurationError(
            f"fine-tuning needs reviews of at least {fold_count} registrable domain names"
        )


def _has_both_labels(labels: NDArray[np.bool_]) -> bool:
    return bool(labels.any()) and not bool(labels.all())
