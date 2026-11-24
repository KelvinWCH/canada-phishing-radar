from pathlib import Path

import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.lightgbm_risk_model import METADATA_FILE_NAME
from phishing_radar.scoring.risk_features import RiskFeatures
from phishing_radar.scoring.risk_model_metadata import RiskModelMetadata
from phishing_radar.training.feed_domain_name_file import FEED_DOMAIN_NAMES_FILE_NAME
from phishing_radar.training.models.segment_kind import SegmentKind
from phishing_radar.training.risk_model_describer import RiskModelDescriber
from phishing_radar.training.risk_model_insights import (
    CALIBRATION_BAND_COUNT,
    HISTOGRAM_BIN_COUNT,
    MIN_LEGITIMATE_ROWS,
    THRESHOLD_STEP_COUNT,
    RiskModelInsights,
)
from phishing_radar.training.risk_model_trainer import RiskModelTrainer
from tests.examples.fictional_brands import FICTIONAL_BRANDS
from tests.examples.risk_model_examples import SMALL_SETTINGS, write_training_folder
from tests.fakes.fake_clock import DEFAULT_START, FakeClock


def _display_name(domain_name: DomainName) -> str:
    return domain_name.unicode_form.replace(".", "[.]")


@pytest.fixture(scope="module")
def folders(
    tmp_path_factory: pytest.TempPathFactory,
    fictional_risk_features: RiskFeatures,
    fictional_public_suffix_list: PublicSuffixList,
) -> tuple[Path, Path]:
    """A training folder and the model trained on it."""
    training_folder = write_training_folder(tmp_path_factory.mktemp("training"))
    model_folder = tmp_path_factory.mktemp("models") / "risk-model-v1"
    trainer = RiskModelTrainer(
        FICTIONAL_BRANDS, fictional_risk_features, fictional_public_suffix_list, FakeClock(), SMALL_SETTINGS
    )
    trainer.train(training_folder, model_folder)
    return training_folder, model_folder


@pytest.fixture(scope="module")
def describer(
    fictional_risk_features: RiskFeatures, fictional_public_suffix_list: PublicSuffixList
) -> RiskModelDescriber:
    return RiskModelDescriber(
        FICTIONAL_BRANDS, fictional_risk_features, fictional_public_suffix_list, FakeClock(), _display_name
    )


@pytest.fixture(scope="module")
def insights(describer: RiskModelDescriber, folders: tuple[Path, Path]) -> RiskModelInsights:
    training_folder, model_folder = folders
    return describer.describe(training_folder, model_folder)


def _metadata(model_folder: Path) -> RiskModelMetadata:
    return RiskModelMetadata.model_validate_json(
        (model_folder / METADATA_FILE_NAME).read_text(encoding="utf-8")
    )


def test_the_description_covers_the_test_split_training_measured(
    insights: RiskModelInsights, folders: tuple[Path, Path]
) -> None:
    metadata = _metadata(folders[1])
    test_counts = next(counts for counts in metadata.splits if counts.split == "test")

    assert insights.model_version == metadata.model_version
    assert insights.described_at == DEFAULT_START
    assert insights.input_files == metadata.input_files
    assert insights.site.test_rows == test_counts.rows
    assert insights.site.test_phishing_rows == test_counts.phishing_rows
    assert insights.site.high_threshold == metadata.thresholds.high
    assert insights.site.medium_threshold == metadata.thresholds.medium


def test_confusion_counts_cover_every_hundredth_and_flag_fewer_names_as_the_threshold_rises(
    insights: RiskModelInsights,
) -> None:
    site = insights.site
    counts = site.counts_by_threshold
    flagged = [entry.true_positives + entry.false_positives for entry in counts]

    assert [entry.threshold for entry in counts] == [step / 100 for step in range(THRESHOLD_STEP_COUNT + 1)]
    assert counts[0].true_positives == site.test_phishing_rows
    assert counts[0].false_positives == site.test_rows - site.test_phishing_rows
    assert flagged == sorted(flagged, reverse=True)
    for entry in counts:
        assert entry.true_positives + entry.false_negatives == site.test_phishing_rows
        assert entry.false_positives + entry.true_negatives == site.test_rows - site.test_phishing_rows


def test_the_sample_holds_both_labels_defanged_and_in_score_order(insights: RiskModelInsights) -> None:
    sample = insights.site.threshold_sample
    scores = [name.score for name in sample]

    assert {name.is_phishing for name in sample} == {True, False}
    assert scores == sorted(scores)
    assert len(sample) == insights.site.test_rows
    for name in sample:
        assert "[.]" in name.display_domain_name
        assert "." not in name.display_domain_name.replace("[.]", "")
        assert name.source in {"phiusiil", "tranco", "phishing_feeds"}
        contributions = [abs(reason.contribution) for reason in name.reasons]
        assert contributions == sorted(contributions, reverse=True)
        assert all(contribution > 0 for contribution in contributions)


def test_describing_twice_gives_the_same_insights(
    describer: RiskModelDescriber, folders: tuple[Path, Path], insights: RiskModelInsights
) -> None:
    assert describer.describe(*folders) == insights


def test_calibration_bands_split_the_scores_into_tenths_with_examples(insights: RiskModelInsights) -> None:
    bands = insights.site.calibration_bands

    assert len(bands) == CALIBRATION_BAND_COUNT
    assert sum(band.rows for band in bands) == insights.site.test_rows
    assert [band.score_from for band in bands] == [index / 10 for index in range(CALIBRATION_BAND_COUNT)]
    for band in bands:
        if band.rows == 0:
            assert (band.phishing_share, band.mean_score, band.example_names) == (None, None, [])
        else:
            assert band.mean_score is not None
            assert band.score_from <= band.mean_score <= band.score_to
            assert 1 <= len(band.example_names) <= min(band.rows, 2)


def test_segments_cover_the_split_once_per_kind_and_measure_only_with_enough_legitimate_names(
    insights: RiskModelInsights,
) -> None:
    segments = insights.site.segments

    for kind in SegmentKind:
        assert sum(segment.rows for segment in segments if segment.kind is kind) == insights.site.test_rows
    for segment in segments:
        assert segment.is_measurable is (segment.rows - segment.phishing_rows >= MIN_LEGITIMATE_ROWS)
        if not segment.is_measurable:
            assert segment.precision_at_high is None
            assert segment.recall_at_high is None
            assert segment.false_positive_rate_at_high is None
    assert [segment.segment for segment in segments if segment.kind is SegmentKind.LABEL_COUNT] == ["2", "3"]


def test_label_counts_leave_out_a_leading_www_as_the_model_does(insights: RiskModelInsights) -> None:
    by_segment = {
        segment.segment: segment
        for segment in insights.site.segments
        if segment.kind is SegmentKind.LABEL_COUNT
    }

    assert by_segment["3"].rows == by_segment["3"].phishing_rows
    assert by_segment["2"].rows > by_segment["2"].phishing_rows
    assert insights.site.legitimate_label_count_limit == 2


def test_histograms_and_the_label_count_limit_come_from_the_test_names(insights: RiskModelInsights) -> None:
    site = insights.site

    assert len(site.legitimate_histogram) == len(site.phishing_histogram) == HISTOGRAM_BIN_COUNT
    assert sum(site.phishing_histogram) == site.test_phishing_rows
    assert sum(site.legitimate_histogram) == site.test_rows - site.test_phishing_rows
    assert site.legitimate_label_count_limit == 2


def test_describing_needs_the_files_the_model_was_trained_on(
    describer: RiskModelDescriber, folders: tuple[Path, Path], tmp_path: Path
) -> None:
    training_folder = write_training_folder(tmp_path / "training")
    feed_path = training_folder / FEED_DOMAIN_NAMES_FILE_NAME
    feed_path.write_text(feed_path.read_text(encoding="utf-8") + "another-login.example\n", encoding="utf-8")

    with pytest.raises(ConfigurationError, match="not the ones"):
        describer.describe(training_folder, folders[1])


def test_describing_needs_a_trained_model(describer: RiskModelDescriber, folders: tuple[Path, Path]) -> None:
    with pytest.raises(ConfigurationError, match="metadata"):
        describer.describe(folders[0], folders[0] / "missing-model")
