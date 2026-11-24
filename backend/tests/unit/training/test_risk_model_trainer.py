import hashlib
import json
from pathlib import Path

import pytest

from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.lightgbm_risk_model import (
    METADATA_FILE_NAME,
    MODEL_FILE_NAME,
)
from phishing_radar.scoring.risk_features import RiskFeature, RiskFeatures
from phishing_radar.scoring.risk_model_metadata import RiskModelMetadata
from phishing_radar.site.contract import ModelFile
from phishing_radar.training.phiusiil_url_file import PHIUSIIL_ARCHIVE_NAME
from phishing_radar.training.risk_model_trainer import TRAINED_RISK_MODEL_VERSION, RiskModelTrainer
from phishing_radar.training.tranco_archive import TRANCO_ARCHIVE_NAME
from tests.examples.fictional_brands import FICTIONAL_BRANDS
from tests.examples.model_file_arithmetic import assert_model_file_adds_up
from tests.examples.risk_model_examples import SMALL_SETTINGS, TRANCO_LIST_ID, write_training_folder
from tests.fakes.fake_clock import DEFAULT_START, FakeClock


def _metadata(model_folder: Path) -> RiskModelMetadata:
    return RiskModelMetadata.model_validate_json(
        (model_folder / METADATA_FILE_NAME).read_text(encoding="utf-8")
    )


def _trainer(risk_features: RiskFeatures, public_suffix_list: PublicSuffixList) -> RiskModelTrainer:
    return RiskModelTrainer(FICTIONAL_BRANDS, risk_features, public_suffix_list, FakeClock(), SMALL_SETTINGS)


def test_training_writes_the_trees_and_metadata_the_scorer_needs(trained_model_folder: Path) -> None:
    metadata = _metadata(trained_model_folder)

    assert (trained_model_folder / MODEL_FILE_NAME).is_file()
    assert metadata.model_version == TRAINED_RISK_MODEL_VERSION
    assert metadata.trained_at == DEFAULT_START
    assert [entry.key for entry in metadata.features] == [feature.value for feature in RiskFeature]
    assert [entry.label for entry in metadata.features] == [feature.label for feature in RiskFeature]
    assert set(metadata.top_level_domains) == {"test", "example"}
    assert metadata.thresholds.medium <= metadata.thresholds.high
    assert len(metadata.calibration.raw_scores) == len(metadata.calibration.calibrated_scores)
    assert [baseline.name for baseline in metadata.baselines] == ["Rules only", "Logistic regression"]
    assert [check.level for check in metadata.threshold_checks] == ["high", "medium"]


def test_metadata_records_the_inputs_and_what_happened_to_every_row(trained_model_folder: Path) -> None:
    metadata = _metadata(trained_model_folder)
    counts_by_source = {counts.source: counts for counts in metadata.sources}

    assert [input_file.file_name for input_file in metadata.input_files] == [
        PHIUSIIL_ARCHIVE_NAME,
        TRANCO_ARCHIVE_NAME,
        "feed-domain-names.txt",
    ]
    assert metadata.tranco_list_id == TRANCO_LIST_ID
    phiusiil = counts_by_source["phiusiil"]
    assert (phiusiil.ip_hosts_skipped, phiusiil.unparseable_rows_skipped) == (1, 1)
    assert phiusiil.conflicting_rows_dropped == 3
    assert phiusiil.duplicate_rows_dropped == 1
    assert (phiusiil.phishing_rows_kept, phiusiil.legitimate_rows_kept) == (240, 149)
    assert counts_by_source["tranco"].official_domain_names_dropped == 1
    assert counts_by_source["phishing_feeds"].phishing_rows_kept == 60
    assert sum(split.rows for split in metadata.splits) == metadata.site.training_rows == 598
    assert metadata.site.positive_rows == 300


def test_site_summary_matches_the_published_model_contract(trained_model_folder: Path) -> None:
    site_json = json.dumps(json.loads((trained_model_folder / METADATA_FILE_NAME).read_text())["site"])

    model_file = ModelFile.model_validate_json(site_json)

    assert model_file.model_version == TRAINED_RISK_MODEL_VERSION
    assert model_file.feature_count == len(RiskFeature)
    assert len(model_file.feature_importance) == len(RiskFeature)
    assert [point.recall for point in model_file.pr_curve] == sorted(
        point.recall for point in model_file.pr_curve
    )


def test_site_summary_repeats_the_metadata_with_the_test_counts(trained_model_folder: Path) -> None:
    metadata = _metadata(trained_model_folder)
    site = metadata.site

    assert_model_file_adds_up(ModelFile.model_validate_json(site.model_dump_json()))
    assert (site.description, site.training_parameters) == (metadata.description, metadata.parameters)
    assert (site.metrics, site.validation_metrics) == (metadata.metrics, metadata.validation_metrics)
    assert site.uncalibrated_metrics == metadata.raw_metrics
    assert site.baselines == metadata.baselines
    assert (site.split_row_counts, site.source_row_counts) == (metadata.splits, metadata.sources)
    assert (site.input_files, site.tranco_list_id) == (metadata.input_files, TRANCO_LIST_ID)
    assert site.conflicting_registrable_domain_names == metadata.conflicting_registrable_domain_names
    assert site.host_mismatch_count == metadata.host_mismatch_count
    assert [check.model_dump(exclude={"test_confusion_counts"}) for check in site.threshold_checks] == [
        check.model_dump() for check in metadata.threshold_checks
    ]


def test_site_tree_count_is_the_trees_saved(trained_model_folder: Path) -> None:
    model_lines = (trained_model_folder / MODEL_FILE_NAME).read_text(encoding="utf-8").splitlines()

    tree_count = _metadata(trained_model_folder).site.tree_count

    assert tree_count == sum(1 for line in model_lines if line.startswith("Tree="))
    assert 0 < tree_count <= SMALL_SETTINGS.boosting_rounds


def test_the_same_seed_trains_the_same_trees(
    tmp_path: Path,
    trained_model_folder: Path,
    fictional_risk_features: RiskFeatures,
    fictional_public_suffix_list: PublicSuffixList,
) -> None:
    training_folder = write_training_folder(tmp_path / "training")

    report = _trainer(fictional_risk_features, fictional_public_suffix_list).train(
        training_folder, tmp_path / "again"
    )

    def digest(folder: Path) -> str:
        return hashlib.sha256((folder / MODEL_FILE_NAME).read_bytes()).hexdigest()

    assert digest(tmp_path / "again") == digest(trained_model_folder)
    assert report.model_file_bytes == (tmp_path / "again" / MODEL_FILE_NAME).stat().st_size
    assert report.training_rows == 598
    assert TRAINED_RISK_MODEL_VERSION in report.describe()
    assert set(report.metrics_by_baseline) == {"Rules only", "Logistic regression"}


def test_training_without_feed_names_still_works(
    tmp_path: Path, fictional_risk_features: RiskFeatures, fictional_public_suffix_list: PublicSuffixList
) -> None:
    training_folder = write_training_folder(tmp_path / "training", with_feed_names=False)

    report = _trainer(fictional_risk_features, fictional_public_suffix_list).train(
        training_folder, tmp_path / "model"
    )

    assert report.positive_rows == 240
    assert "phishing_feeds" not in {counts.source for counts in _metadata(tmp_path / "model").sources}


def test_training_needs_the_datasets(
    tmp_path: Path, fictional_risk_features: RiskFeatures, fictional_public_suffix_list: PublicSuffixList
) -> None:
    with pytest.raises(ConfigurationError):
        _trainer(fictional_risk_features, fictional_public_suffix_list).train(tmp_path, tmp_path / "model")
