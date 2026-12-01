import json
import re
from pathlib import Path
from typing import Final

import pytest

from phishing_radar.brands.toml_brand_catalog import TomlBrandCatalog
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.lightgbm_risk_model import (
    METADATA_FILE_NAME,
    MODEL_FILE_NAME,
    RISK_MODEL_VERSION,
    LightgbmRiskModel,
)
from phishing_radar.scoring.models.risk_score import RiskThresholds
from phishing_radar.scoring.risk_features import RiskFeature, RiskFeatures
from phishing_radar.scoring.risk_model_metadata import RiskModelMetadata
from phishing_radar.site.contract import ModelFile
from phishing_radar.training.phiusiil_url_file import PHIUSIIL_ARCHIVE_NAME
from phishing_radar.training.risk_model_fine_tuner import FINE_TUNED_RISK_MODEL_VERSION
from phishing_radar.training.risk_model_trainer import TRAINED_RISK_MODEL_VERSION
from phishing_radar.training.tranco_archive import TRANCO_ARCHIVE_NAME
from tests.examples.model_file_arithmetic import assert_model_file_adds_up
from tests.examples.risk_model_examples import make_candidate
from tests.fakes.fake_clock import FakeClock

BACKEND_FOLDER: Final = Path(__file__).resolve().parents[3]
TRAINED_MODELS_FOLDER: Final = BACKEND_FOLDER / "trained_models"
COMMITTED_MODEL_VERSIONS: Final = (TRAINED_RISK_MODEL_VERSION, FINE_TUNED_RISK_MODEL_VERSION)
BRANDS_TOML_PATH: Final = BACKEND_FOLDER / "config" / "brands.toml"
MAX_MODEL_FILE_BYTES: Final = 3 * 1024 * 1024
TRANCO_LIST_ID: Final = "GQ5JK"
SHA256_BY_INPUT_FILE_NAME: Final = {
    PHIUSIIL_ARCHIVE_NAME: "0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a",
    TRANCO_ARCHIVE_NAME: "eb0595ebcc8ac819fef7f2886ab590543e303b592b10446e382a9a95bdbefe56",
}
SUSPICIOUS_NAME: Final = "secure-login-verify-account.test"
PLAIN_NAME: Final = "museum-shop.test"
BATCH_NAMES: Final = (
    SUSPICIOUS_NAME,
    PLAIN_NAME,
    "login.secure-portal.test",
    "secure-portal.test",
    "verify-account-update7.example",
    "a.b.c.d.example.test",
    "xn--80ak6aa92e.test",
)


@pytest.fixture(scope="module", params=COMMITTED_MODEL_VERSIONS)
def model_folder(request: pytest.FixtureRequest) -> Path:
    """One committed model's folder; every test that takes it runs once per committed model."""
    version: str = request.param
    return TRAINED_MODELS_FOLDER / version


@pytest.fixture(scope="module")
def metadata(model_folder: Path) -> RiskModelMetadata:
    return RiskModelMetadata.model_validate_json(
        (model_folder / METADATA_FILE_NAME).read_text(encoding="utf-8")
    )


def test_the_pipeline_scores_with_a_committed_model() -> None:
    assert RISK_MODEL_VERSION in COMMITTED_MODEL_VERSIONS


def test_committed_site_summary_matches_the_published_model_contract(model_folder: Path) -> None:
    raw_metadata = json.loads((model_folder / METADATA_FILE_NAME).read_text(encoding="utf-8"))

    model_file = ModelFile.model_validate_json(json.dumps(raw_metadata["site"]))

    assert model_file.model_version == model_folder.name
    assert model_file.feature_count == len(RiskFeature)
    assert [point.recall for point in model_file.pr_curve] == sorted(
        point.recall for point in model_file.pr_curve
    )


def test_committed_site_numbers_agree_with_each_other(model_folder: Path) -> None:
    raw_metadata = json.loads((model_folder / METADATA_FILE_NAME).read_text(encoding="utf-8"))

    assert_model_file_adds_up(ModelFile.model_validate_json(json.dumps(raw_metadata["site"])))


def test_committed_site_summary_repeats_the_metadata(metadata: RiskModelMetadata) -> None:
    site = metadata.site

    assert site.description == metadata.description
    assert site.training_parameters == metadata.parameters
    assert (site.metrics, site.validation_metrics) == (metadata.metrics, metadata.validation_metrics)
    assert site.uncalibrated_metrics == metadata.raw_metrics
    assert site.baselines == metadata.baselines
    assert site.split_row_counts == metadata.splits
    assert site.source_row_counts == metadata.sources
    assert (site.input_files, site.tranco_list_id) == (metadata.input_files, metadata.tranco_list_id)
    assert [check.model_dump(exclude={"test_confusion_counts"}) for check in site.threshold_checks] == [
        check.model_dump() for check in metadata.threshold_checks
    ]


def test_committed_tree_count_is_the_trees_in_the_model_file(
    model_folder: Path, metadata: RiskModelMetadata
) -> None:
    model_lines = (model_folder / MODEL_FILE_NAME).read_text(encoding="utf-8").splitlines()

    assert metadata.site.tree_count == sum(1 for line in model_lines if line.startswith("Tree="))
    added_rounds = 0 if metadata.fine_tuning is None else metadata.fine_tuning.parameters.boosting_rounds
    assert metadata.site.tree_count == metadata.parameters.boosting_rounds + added_rounds


def test_committed_features_are_the_ones_the_code_computes(metadata: RiskModelMetadata) -> None:
    assert [entry.key for entry in metadata.features] == [feature.value for feature in RiskFeature]
    assert [entry.label for entry in metadata.features] == [feature.label for feature in RiskFeature]


def test_committed_model_file_stays_small(model_folder: Path) -> None:
    assert (model_folder / MODEL_FILE_NAME).stat().st_size < MAX_MODEL_FILE_BYTES


def test_committed_model_beats_both_baselines(metadata: RiskModelMetadata) -> None:
    assert {baseline.name for baseline in metadata.baselines} == {"Rules only", "Logistic regression"}
    for baseline in metadata.baselines:
        assert metadata.metrics.pr_auc > baseline.metrics.pr_auc
        assert metadata.metrics.roc_auc > baseline.metrics.roc_auc


def test_committed_thresholds_reach_their_precision_on_validation(metadata: RiskModelMetadata) -> None:
    assert metadata.thresholds.medium <= metadata.thresholds.high
    for check in metadata.threshold_checks:
        assert check.validation_precision >= check.target_precision


def test_committed_metadata_records_the_input_files_and_tranco_list(metadata: RiskModelMetadata) -> None:
    sha256_by_file_name = {input_file.file_name: input_file.sha256 for input_file in metadata.input_files}

    assert sha256_by_file_name.items() >= SHA256_BY_INPUT_FILE_NAME.items()
    assert all(re.fullmatch(r"[0-9a-f]{64}", sha256) for sha256 in sha256_by_file_name.values())
    assert metadata.tranco_list_id == TRANCO_LIST_ID
    assert sum(split.rows for split in metadata.splits) == metadata.site.training_rows


def test_committed_model_scores_with_the_real_brand_catalog(
    model_folder: Path,
    metadata: RiskModelMetadata,
    packaged_public_suffix_list: PublicSuffixList,
    confusable_skeleton: ConfusableSkeleton,
) -> None:
    brands = TomlBrandCatalog.load(BRANDS_TOML_PATH).find_all()
    risk_features = RiskFeatures(brands, packaged_public_suffix_list, confusable_skeleton)
    model = LightgbmRiskModel(model_folder, risk_features, FakeClock())
    candidates = [make_candidate(SUSPICIOUS_NAME), make_candidate(PLAIN_NAME)]
    evidence = [Evidence(candidate_id=candidate.candidate_id) for candidate in candidates]

    suspicious, plain = model.score(candidates, evidence)

    thresholds = RiskThresholds(high=metadata.thresholds.high, medium=metadata.thresholds.medium)
    assert model.model_version == model_folder.name
    assert 0.0 <= plain.value < suspicious.value <= 1.0
    for score in (suspicious, plain):
        assert score.level is thresholds.level_for(score.value)
        assert score.reasons


def test_committed_model_scores_a_batch_of_names_exactly_as_it_explains_each_one(
    model_folder: Path, packaged_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> None:
    brands = TomlBrandCatalog.load(BRANDS_TOML_PATH).find_all()
    risk_features = RiskFeatures(brands, packaged_public_suffix_list, confusable_skeleton)
    model = LightgbmRiskModel(model_folder, risk_features, FakeClock())
    domain_names = [DomainName.parse(text) for text in BATCH_NAMES]

    scores = model.score_domain_names(domain_names)

    assert scores == [model.explain(domain_name).score for domain_name in domain_names]


def test_the_fine_tuned_model_ranks_reviews_it_never_trained_on_better_than_its_base() -> None:
    metadata = RiskModelMetadata.model_validate_json(
        (TRAINED_MODELS_FOLDER / FINE_TUNED_RISK_MODEL_VERSION / METADATA_FILE_NAME).read_text(
            encoding="utf-8"
        )
    )

    assert metadata.fine_tuning is not None
    assert metadata.fine_tuning.base_model_version == TRAINED_RISK_MODEL_VERSION
    comparisons = [metadata.fine_tuning.out_of_fold, metadata.fine_tuning.holdout]
    for comparison in comparisons:
        assert comparison is not None
        assert comparison.fine_tuned.pr_auc > comparison.base.pr_auc
        assert comparison.fine_tuned.roc_auc > comparison.base.roc_auc
