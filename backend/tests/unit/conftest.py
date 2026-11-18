from pathlib import Path

import pytest

from phishing_radar.lookalikes.brand_lookalike_detector import BrandLookalikeDetector
from phishing_radar.lookalikes.comparable_name import ComparableNameReader
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.risk_features import RiskFeatures
from phishing_radar.training.risk_model_trainer import RiskModelTrainer
from tests.examples.fictional_brands import FICTIONAL_BRANDS, FICTIONAL_PUBLIC_SUFFIX_LIST_TEXT
from tests.examples.risk_model_examples import SMALL_SETTINGS, write_training_folder
from tests.fakes.fake_clock import FakeClock


@pytest.fixture(scope="session")
def confusable_skeleton() -> ConfusableSkeleton:
    return ConfusableSkeleton.load_packaged()


@pytest.fixture(scope="session")
def packaged_public_suffix_list() -> PublicSuffixList:
    return PublicSuffixList.load_packaged()


@pytest.fixture(scope="session")
def fictional_public_suffix_list() -> PublicSuffixList:
    return PublicSuffixList.parse(FICTIONAL_PUBLIC_SUFFIX_LIST_TEXT)


@pytest.fixture(scope="session")
def fictional_reader(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> ComparableNameReader:
    return ComparableNameReader(fictional_public_suffix_list, confusable_skeleton)


@pytest.fixture(scope="session")
def fictional_detector(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> BrandLookalikeDetector:
    return BrandLookalikeDetector(FICTIONAL_BRANDS, fictional_public_suffix_list, confusable_skeleton)


@pytest.fixture(scope="session")
def fictional_risk_features(
    fictional_public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton
) -> RiskFeatures:
    return RiskFeatures(FICTIONAL_BRANDS, fictional_public_suffix_list, confusable_skeleton)


@pytest.fixture(scope="session")
def trained_model_folder(
    tmp_path_factory: pytest.TempPathFactory,
    fictional_risk_features: RiskFeatures,
    fictional_public_suffix_list: PublicSuffixList,
) -> Path:
    """A model trained once on the fictional training files, for the tests that only read it."""
    training_folder = write_training_folder(tmp_path_factory.mktemp("training"))
    model_folder = tmp_path_factory.mktemp("models") / "risk-model-v1"
    trainer = RiskModelTrainer(
        FICTIONAL_BRANDS, fictional_risk_features, fictional_public_suffix_list, FakeClock(), SMALL_SETTINGS
    )
    trainer.train(training_folder, model_folder)
    return model_folder
