from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, override

import lightgbm
import numpy as np
from numpy.typing import NDArray
from pydantic import ValidationError

from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.lookalikes.top_level_domain_codes import TopLevelDomainCodes
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.isotonic_calibration import IsotonicCalibration
from phishing_radar.scoring.models.risk_score import RiskScore, RiskThresholds, ScoreReason
from phishing_radar.scoring.models.score_breakdown import ContributionScale, ScoreBreakdown
from phishing_radar.scoring.risk_features import RiskFeature, RiskFeatures, RiskFeatureValues
from phishing_radar.scoring.risk_model_metadata import RiskModelMetadata

RISK_MODEL_VERSION: Final = "risk-model-v2"
MODEL_FILE_NAME: Final = "model.txt"
METADATA_FILE_NAME: Final = "metadata.json"
MAX_REASON_COUNT: Final = 5
PREDICTION_THREADS: Final = 2
CONTRIBUTION_DECIMALS: Final = 4


def predict_probabilities(
    booster: lightgbm.Booster, matrix: NDArray[np.float32], *, contributions: bool = False
) -> NDArray[np.float64]:
    """The booster's phishing probability for each row."""
    result = booster.predict(matrix, pred_contrib=contributions, num_threads=PREDICTION_THREADS)
    if not isinstance(result, np.ndarray):
        raise InvalidValueError("LightGBM returned sparse output for a dense matrix")
    return np.asarray(result, dtype=np.float64)


@dataclass(frozen=True, slots=True, kw_only=True)
class _LoadedModel:
    booster: lightgbm.Booster
    metadata: RiskModelMetadata
    top_level_domain_codes: TopLevelDomainCodes
    calibration: IsotonicCalibration
    thresholds: RiskThresholds


class LightgbmRiskModel(RiskModel):
    """The risk model ``RiskModelTrainer`` trained, read from its folder (``model.txt``, ``metadata.json``).

    The score is the booster's probability after the saved isotonic calibration; the level comes from the
    saved thresholds; the reasons are the 5 features with the largest SHAP contributions. Version 1 is
    lexical only: it reads each candidate's domain name and ignores ``evidence``, which the interface still
    takes so later versions can add registration, hosting and page features. The model folder is read on
    first use, and the booster stays small (a few hundred trees).
    """

    def __init__(self, model_folder: Path, risk_features: RiskFeatures, clock: Clock) -> None:
        self._model_folder = model_folder
        self._risk_features = risk_features
        self._clock = clock
        self._loaded: _LoadedModel | None = None

    @property
    @override
    def model_version(self) -> str:
        return self._load().metadata.model_version

    @override
    def score(self, candidates: Sequence[Candidate], evidence: Sequence[Evidence]) -> list[RiskScore]:
        if len(candidates) != len(evidence):
            raise InvalidValueError("score() needs one evidence entry per candidate")
        if not candidates:
            return []
        model = self._load()
        values = [self._risk_features.compute(candidate.domain_name) for candidate in candidates]
        matrix = _feature_matrix(values, model.top_level_domain_codes)
        calibrated = model.calibration.apply(predict_probabilities(model.booster, matrix))
        contributions = predict_probabilities(model.booster, matrix, contributions=True)
        scored_at = self._clock.now()
        return [
            RiskScore(
                candidate_id=candidate.candidate_id,
                value=float(calibrated[index]),
                level=model.thresholds.level_for(float(calibrated[index])),
                reasons=_explain(values[index], contributions[index]),
                model_version=model.metadata.model_version,
                scored_at=scored_at,
            )
            for index, candidate in enumerate(candidates)
        ]

    @override
    def score_domain_names(self, domain_names: Sequence[DomainName]) -> list[float]:
        if not domain_names:
            return []
        model = self._load()
        values = [self._risk_features.compute(domain_name) for domain_name in domain_names]
        matrix = _feature_matrix(values, model.top_level_domain_codes)
        calibrated = model.calibration.apply(predict_probabilities(model.booster, matrix))
        return [float(score) for score in calibrated]

    @override
    def explain(self, domain_name: DomainName) -> ScoreBreakdown:
        model = self._load()
        values = self._risk_features.compute(domain_name)
        matrix = _feature_matrix([values], model.top_level_domain_codes)
        probability = predict_probabilities(model.booster, matrix)
        calibrated = model.calibration.apply(probability)
        contributions = predict_probabilities(model.booster, matrix, contributions=True)[0]
        features = list(RiskFeature)
        base_value = float(contributions[len(features)])
        reasons = tuple(
            ScoreReason(
                feature=feature.value, label=values.describe(feature), contribution=float(contribution)
            )
            for feature, contribution in zip(features, contributions[: len(features)], strict=True)
        )
        return ScoreBreakdown(
            model_version=model.metadata.model_version,
            scale=ContributionScale.LOG_ODDS,
            base_value=base_value,
            reasons=reasons,
            raw_value=base_value + sum(reason.contribution for reason in reasons),
            uncalibrated_score=float(probability[0]),
            score=float(calibrated[0]),
            spans=self._risk_features.locate(domain_name, values),
        )

    def _load(self) -> _LoadedModel:
        if self._loaded is None:
            self._loaded = self._read_model_folder()
        return self._loaded

    def _read_model_folder(self) -> _LoadedModel:
        metadata_path = self._model_folder / METADATA_FILE_NAME
        model_path = self._model_folder / MODEL_FILE_NAME
        try:
            metadata = RiskModelMetadata.model_validate_json(metadata_path.read_text(encoding="utf-8"))
        except (OSError, ValidationError) as error:
            raise ConfigurationError(f"cannot read the risk model metadata at {metadata_path}") from error
        if [entry.key for entry in metadata.features] != [feature.value for feature in RiskFeature]:
            raise ConfigurationError(f"the model in {self._model_folder} was trained on other features")
        if not model_path.is_file():
            raise ConfigurationError(f"no trained model at {model_path}")
        try:
            booster = lightgbm.Booster(model_file=model_path)
        except lightgbm.basic.LightGBMError as error:
            raise ConfigurationError(f"cannot load the trained model at {model_path}") from error
        if booster.num_feature() != len(RiskFeature):
            raise ConfigurationError(f"the model at {model_path} expects {booster.num_feature()} features")
        try:
            return _LoadedModel(
                booster=booster,
                metadata=metadata,
                top_level_domain_codes=TopLevelDomainCodes(metadata.top_level_domains),
                calibration=IsotonicCalibration.from_points(
                    metadata.calibration.raw_scores, metadata.calibration.calibrated_scores
                ),
                thresholds=RiskThresholds(high=metadata.thresholds.high, medium=metadata.thresholds.medium),
            )
        except InvalidValueError as error:
            raise ConfigurationError(f"the risk model metadata at {metadata_path} is invalid") from error


def _feature_matrix(
    values: Sequence[RiskFeatureValues], top_level_domain_codes: TopLevelDomainCodes
) -> NDArray[np.float32]:
    return np.array([row.to_row(top_level_domain_codes) for row in values], dtype=np.float32).reshape(
        len(values), len(RiskFeature)
    )


def _explain(values: RiskFeatureValues, contributions: NDArray[np.float64]) -> tuple[ScoreReason, ...]:
    feature_contributions = contributions[: len(RiskFeature)]
    order = np.argsort(-np.abs(feature_contributions), kind="stable")
    reasons: list[ScoreReason] = []
    for index in order[:MAX_REASON_COUNT]:
        contribution = round(float(feature_contributions[index]), CONTRIBUTION_DECIMALS)
        if contribution != 0:
            feature = list(RiskFeature)[int(index)]
            reasons.append(
                ScoreReason(feature=feature.value, label=values.describe(feature), contribution=contribution)
            )
    return tuple(reasons)
