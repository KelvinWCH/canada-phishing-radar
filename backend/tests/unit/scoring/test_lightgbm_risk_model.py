import json
import math
import shutil
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.evidence.models.evidence import Evidence, RegistrationRecord
from phishing_radar.scoring.lightgbm_risk_model import (
    MAX_REASON_COUNT,
    METADATA_FILE_NAME,
    MODEL_FILE_NAME,
    LightgbmRiskModel,
)
from phishing_radar.scoring.models.risk_score import RiskThresholds
from phishing_radar.scoring.models.score_breakdown import ContributionScale
from phishing_radar.scoring.risk_features import RiskFeature, RiskFeatures
from phishing_radar.scoring.risk_model_metadata import RiskModelMetadata
from phishing_radar.training.risk_model_trainer import TRAINED_RISK_MODEL_VERSION
from tests.examples.risk_model_examples import make_candidate
from tests.fakes.fake_clock import DEFAULT_START, FakeClock

TEXTS = ["examplebank-login-update.example", "secure-login7.freehost.test", "bakery7.test"]


@pytest.fixture
def model(trained_model_folder: Path, fictional_risk_features: RiskFeatures) -> LightgbmRiskModel:
    return LightgbmRiskModel(trained_model_folder, fictional_risk_features, FakeClock())


def _bare_evidence(texts: list[str]) -> list[Evidence]:
    return [Evidence(candidate_id=make_candidate(text).candidate_id) for text in texts]


def _thresholds(model_folder: Path) -> RiskThresholds:
    metadata = RiskModelMetadata.model_validate_json((model_folder / METADATA_FILE_NAME).read_text())
    return RiskThresholds(high=metadata.thresholds.high, medium=metadata.thresholds.medium)


def test_scores_each_candidate_with_its_level_and_reasons(
    model: LightgbmRiskModel, trained_model_folder: Path
) -> None:
    candidates = [make_candidate(text) for text in TEXTS]

    scores = model.score(candidates, _bare_evidence(TEXTS))

    thresholds = _thresholds(trained_model_folder)
    assert [score.candidate_id for score in scores] == [candidate.candidate_id for candidate in candidates]
    for score in scores:
        assert 0.0 <= score.value <= 1.0
        assert score.level is thresholds.level_for(score.value)
        assert score.model_version == TRAINED_RISK_MODEL_VERSION
        assert score.scored_at == DEFAULT_START
        assert 1 <= len(score.reasons) <= MAX_REASON_COUNT
        magnitudes = [abs(reason.contribution) for reason in score.reasons]
        assert magnitudes == sorted(magnitudes, reverse=True)
        assert {reason.feature for reason in score.reasons} <= {feature.value for feature in RiskFeature}
    assert scores[0].value > scores[2].value
    assert scores[1].value > scores[2].value


def test_reason_labels_describe_the_candidates_own_name(
    model: LightgbmRiskModel, fictional_risk_features: RiskFeatures
) -> None:
    candidate = make_candidate(TEXTS[1])

    [score] = model.score([candidate], _bare_evidence(TEXTS[1:2]))

    values = fictional_risk_features.compute(candidate.domain_name)
    for reason in score.reasons:
        assert reason.label == values.describe(RiskFeature(reason.feature))


def test_version_one_ignores_evidence(model: LightgbmRiskModel) -> None:
    candidate = make_candidate(TEXTS[0])
    registration = RegistrationRecord(
        domain_name=candidate.domain_name,
        registered_on=date(2026, 12, 8),
        registrar_name="Example Registrar Inc.",
        checked_at=datetime(2026, 12, 9, tzinfo=UTC),
    )
    evidence = Evidence(candidate_id=candidate.candidate_id, registration=registration)

    assert model.score([candidate], [evidence]) == model.score([candidate], _bare_evidence(TEXTS[:1]))


def test_score_needs_one_evidence_entry_per_candidate(model: LightgbmRiskModel) -> None:
    with pytest.raises(InvalidValueError):
        model.score([make_candidate(TEXTS[0])], [])


def test_nothing_to_score_never_reads_the_model_folder(
    tmp_path: Path, fictional_risk_features: RiskFeatures
) -> None:
    model = LightgbmRiskModel(tmp_path / "missing", fictional_risk_features, FakeClock())

    assert model.score([], []) == []
    with pytest.raises(ConfigurationError):
        _ = model.model_version


def test_version_comes_from_the_metadata(model: LightgbmRiskModel) -> None:
    assert model.model_version == TRAINED_RISK_MODEL_VERSION


def test_a_model_trained_on_other_features_is_refused(
    tmp_path: Path, trained_model_folder: Path, fictional_risk_features: RiskFeatures
) -> None:
    folder = tmp_path / "model"
    shutil.copytree(trained_model_folder, folder)
    metadata = json.loads((folder / METADATA_FILE_NAME).read_text())
    metadata["features"] = metadata["features"][::-1]
    (folder / METADATA_FILE_NAME).write_text(json.dumps(metadata))
    model = LightgbmRiskModel(folder, fictional_risk_features, FakeClock())

    with pytest.raises(ConfigurationError):
        model.score([make_candidate(TEXTS[0])], _bare_evidence(TEXTS[:1]))


@pytest.mark.parametrize("damaged_file", [MODEL_FILE_NAME, METADATA_FILE_NAME])
def test_a_missing_or_damaged_file_is_a_configuration_error(
    tmp_path: Path, trained_model_folder: Path, fictional_risk_features: RiskFeatures, damaged_file: str
) -> None:
    folder = tmp_path / "model"
    shutil.copytree(trained_model_folder, folder)
    (folder / damaged_file).write_text("not a model")
    model = LightgbmRiskModel(folder, fictional_risk_features, FakeClock())

    with pytest.raises(ConfigurationError):
        model.score([make_candidate(TEXTS[0])], _bare_evidence(TEXTS[:1]))


@pytest.mark.parametrize("text", TEXTS)
def test_explain_gives_the_score_that_score_gives(model: LightgbmRiskModel, text: str) -> None:
    candidate = make_candidate(text)
    [risk_score] = model.score([candidate], [Evidence(candidate_id=candidate.candidate_id)])

    breakdown = model.explain(candidate.domain_name)

    assert breakdown.score == risk_score.value
    assert breakdown.model_version == risk_score.model_version


@pytest.mark.parametrize("text", TEXTS)
def test_explain_lists_every_feature_and_adds_up_to_the_raw_value(
    model: LightgbmRiskModel, text: str
) -> None:
    breakdown = model.explain(DomainName.parse(text))

    assert breakdown.scale is ContributionScale.LOG_ODDS
    assert [reason.feature for reason in breakdown.reasons] == [feature.value for feature in RiskFeature]
    total = breakdown.base_value + sum(reason.contribution for reason in breakdown.reasons)
    assert breakdown.raw_value == pytest.approx(total)
    assert breakdown.uncalibrated_score == pytest.approx(1 / (1 + math.exp(-breakdown.raw_value)), abs=1e-6)


def test_explain_starts_every_name_from_the_same_base_value(model: LightgbmRiskModel) -> None:
    base_values = {model.explain(DomainName.parse(text)).base_value for text in TEXTS}

    assert len(base_values) == 1


def test_explain_places_the_brand_word_in_the_name(model: LightgbmRiskModel) -> None:
    breakdown = model.explain(DomainName.parse("examplebank-login-update.example"))

    brand_spans = [span for span in breakdown.spans if span.feature == RiskFeature.BRAND_SIMILARITY]
    assert [(span.start, span.end) for span in brand_spans] == [(0, 11)]


def test_scoring_names_in_a_batch_gives_each_candidates_score(model: LightgbmRiskModel) -> None:
    candidates = [make_candidate(text) for text in TEXTS]
    risk_scores = model.score(candidates, _bare_evidence(TEXTS))

    scores = model.score_domain_names([candidate.domain_name for candidate in candidates])

    assert scores == [risk_score.value for risk_score in risk_scores]


def test_scoring_names_in_a_batch_gives_exactly_the_score_each_explanation_gives(
    model: LightgbmRiskModel,
) -> None:
    domain_names = [DomainName.parse(text) for text in TEXTS]

    scores = model.score_domain_names(domain_names)

    assert scores == [model.explain(domain_name).score for domain_name in domain_names]


def test_scoring_no_names_never_reads_the_model_folder(
    tmp_path: Path, fictional_risk_features: RiskFeatures
) -> None:
    model = LightgbmRiskModel(tmp_path / "missing", fictional_risk_features, FakeClock())

    assert model.score_domain_names([]) == []
