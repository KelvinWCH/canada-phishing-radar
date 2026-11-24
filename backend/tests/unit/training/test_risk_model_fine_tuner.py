import dataclasses
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Final, override

import lightgbm
import numpy as np
import pytest

from phishing_radar.candidates.models.candidate_review import CandidateReview, ReviewFinding, ReviewVerdict
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.lookalikes.interfaces.lookalike_detector import LookalikeDetector
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.lightgbm_risk_model import (
    METADATA_FILE_NAME,
    MODEL_FILE_NAME,
    LightgbmRiskModel,
)
from phishing_radar.scoring.risk_features import RiskFeatures
from phishing_radar.scoring.risk_model_metadata import LiveReviewCheck, RiskModelMetadata
from phishing_radar.training.risk_model_fine_tuner import (
    FINE_TUNED_RISK_MODEL_VERSION,
    ORDINARY_SOURCE_NAME,
    REVIEWED_SOURCE_NAME,
    LiveTrainingNames,
    RiskModelFineTuner,
    RiskModelFineTuningSettings,
    match_label_count_shares,
    weigh_reviewed_names,
)
from phishing_radar.training.risk_model_trainer import (
    TRAINED_RISK_MODEL_VERSION,
    RiskModelTrainer,
    RiskModelTrainingReport,
)
from tests.examples.fictional_brands import FICTIONAL_BRANDS
from tests.examples.risk_model_examples import SMALL_SETTINGS, make_candidate, write_training_folder
from tests.fakes.fake_clock import FakeClock

REVIEWED_ON: Final = date(2026, 12, 11)
SMALL_FINE_TUNING: Final = RiskModelFineTuningSettings(
    num_threads=1,
    boosting_rounds=10,
    num_leaves=4,
    min_data_in_leaf=2,
    replay_row_count=100,
    ordinary_name_limit=40,
    fold_count=2,
)


def _review(text: str, finding: ReviewFinding | None) -> CandidateReview:
    return CandidateReview(
        domain_name=DomainName.parse(text),
        verdict=finding.verdict if finding else ReviewVerdict.UNDETERMINED,
        note="A fictional review for the tests.",
        reviewer="test",
        reviewed_on=REVIEWED_ON,
        finding=finding,
    )


def _reviews(prefix: str) -> tuple[CandidateReview, ...]:
    real = [
        _review(f"{prefix}examplebank-secure-login{index}.test", ReviewFinding.IMPERSONATION)
        for index in range(6)
    ]
    false_alarms = [
        _review(f"{prefix}examplebank-careers{index}.example", ReviewFinding.UNRELATED_OWNER)
        for index in range(4)
    ]
    brand_own = [
        _review(f"{prefix}examplebank-rewards{index}.example", ReviewFinding.BRAND_OWN) for index in range(2)
    ]
    return (*real, *false_alarms, *brand_own, _review(f"{prefix}examplebank-maybe.test", None))


def _ordinary_names() -> tuple[DomainName, ...]:
    return tuple(
        DomainName.parse(text)
        for index in range(30)
        for text in (f"orchard{index}.test", f"shop{index}.orchard{index}.test")
    )


class _ListedNameDetector(LookalikeDetector):
    """Flags only the listed names, as a better lookalike filter than today's might."""

    def __init__(self, flagged_names: frozenset[DomainName]) -> None:
        self._flagged_names = flagged_names

    @override
    def detect(self, domain_name: DomainName) -> LookalikeMatch | None:
        if domain_name not in self._flagged_names:
            return None
        return LookalikeMatch(
            domain_name=domain_name,
            brand_id=FICTIONAL_BRANDS[0].id,
            match_kind=MatchKind.TYPO,
            matched_text=domain_name.labels[0],
            similarity_ratio=0.9,
        )

    @override
    def detect_certificate_name(self, domain_name: DomainName) -> LookalikeMatch | None:
        return self.detect(domain_name)

    @override
    def detect_feed_target(self, domain_name: DomainName, target_text: str) -> LookalikeMatch | None:
        return None


def _live_names(*, holdout_reviews: tuple[CandidateReview, ...] | None = None) -> LiveTrainingNames:
    return LiveTrainingNames(
        reviews=_reviews(""),
        holdout_reviews=_reviews("early-") if holdout_reviews is None else holdout_reviews,
        holdout_description="The early reviews, judged by a model fine-tuned on the others",
        ordinary_names=_ordinary_names(),
    )


@pytest.fixture(scope="module")
def fine_tuner(
    fictional_risk_features: RiskFeatures, fictional_public_suffix_list: PublicSuffixList
) -> RiskModelFineTuner:
    return RiskModelFineTuner(
        FICTIONAL_BRANDS,
        fictional_risk_features,
        fictional_public_suffix_list,
        FakeClock(),
        SMALL_FINE_TUNING,
    )


@pytest.fixture(scope="module")
def folders(
    tmp_path_factory: pytest.TempPathFactory,
    fictional_risk_features: RiskFeatures,
    fictional_public_suffix_list: PublicSuffixList,
) -> tuple[Path, Path]:
    """The training folder and a base model trained on it."""
    training_folder = write_training_folder(tmp_path_factory.mktemp("training"))
    model_folder = tmp_path_factory.mktemp("models") / TRAINED_RISK_MODEL_VERSION
    trainer = RiskModelTrainer(
        FICTIONAL_BRANDS, fictional_risk_features, fictional_public_suffix_list, FakeClock(), SMALL_SETTINGS
    )
    trainer.train(training_folder, model_folder)
    return training_folder, model_folder


@pytest.fixture(scope="module")
def fine_tuning_report(
    tmp_path_factory: pytest.TempPathFactory, fine_tuner: RiskModelFineTuner, folders: tuple[Path, Path]
) -> RiskModelTrainingReport:
    training_folder, base_folder = folders
    output_folder = tmp_path_factory.mktemp("models") / FINE_TUNED_RISK_MODEL_VERSION
    return fine_tuner.fine_tune(base_folder, training_folder, _live_names(), output_folder)


@pytest.fixture(scope="module")
def fine_tuned_folder(fine_tuning_report: RiskModelTrainingReport) -> Path:
    return fine_tuning_report.model_folder


def _metadata(model_folder: Path) -> RiskModelMetadata:
    return RiskModelMetadata.model_validate_json(
        (model_folder / METADATA_FILE_NAME).read_text(encoding="utf-8")
    )


def test_the_fine_tuned_model_adds_trees_to_its_base_and_scores_names(
    fine_tuned_folder: Path, folders: tuple[Path, Path], fictional_risk_features: RiskFeatures
) -> None:
    base_trees = lightgbm.Booster(model_file=folders[1] / MODEL_FILE_NAME).num_trees()
    fine_tuned_trees = lightgbm.Booster(model_file=fine_tuned_folder / MODEL_FILE_NAME).num_trees()
    model = LightgbmRiskModel(fine_tuned_folder, fictional_risk_features, FakeClock())

    scores = model.score_domain_names([DomainName.parse("examplebank-secure-login9.test")])

    assert fine_tuned_trees == base_trees + SMALL_FINE_TUNING.boosting_rounds
    assert model.model_version == FINE_TUNED_RISK_MODEL_VERSION
    assert 0.0 <= scores[0] <= 1.0


def test_the_fine_tuned_model_keeps_its_base_splits_and_codes(
    fine_tuned_folder: Path, folders: tuple[Path, Path]
) -> None:
    base = _metadata(folders[1])
    fine_tuned = _metadata(fine_tuned_folder)

    assert fine_tuned.top_level_domains == base.top_level_domains
    assert fine_tuned.splits == base.splits
    assert fine_tuned.input_files == base.input_files
    assert fine_tuned.parameters == base.parameters
    assert base.fine_tuning is None


def test_the_record_counts_judged_reviews_and_leaves_undetermined_ones_out(fine_tuned_folder: Path) -> None:
    metadata = _metadata(fine_tuned_folder)
    record = metadata.fine_tuning

    assert record is not None
    assert record.base_model_version == TRAINED_RISK_MODEL_VERSION
    assert (record.reviewed_names, record.real_lookalike_names) == (24, 12)
    assert record.left_out_names == 4
    assert record.undetermined_names_left_out == 2
    assert record.ordinary_names == SMALL_FINE_TUNING.ordinary_name_limit
    assert record.replay_rows == SMALL_FINE_TUNING.replay_row_count
    assert record.parameters.fold_count == SMALL_FINE_TUNING.fold_count
    assert (
        record.parameters.ordinary_names_per_domain_limit == SMALL_FINE_TUNING.ordinary_names_per_domain_limit
    )
    assert record.parameters.max_deep_recall_drop_points == SMALL_FINE_TUNING.max_deep_recall_drop_points
    source_rows = {source.name: source.rows for source in metadata.site.data_sources}
    assert source_rows[REVIEWED_SOURCE_NAME] == 20
    assert source_rows[ORDINARY_SOURCE_NAME] == SMALL_FINE_TUNING.ordinary_name_limit


def _assert_counts_add_up(check: LiveReviewCheck, *, names: int, real: int) -> None:
    assert (check.names, check.real_lookalike_names) == (names, real)
    for counts in (check.high, check.high_or_medium):
        assert counts.true_positives + counts.false_negatives == real
        assert counts.false_positives + counts.true_negatives == names - real
    assert check.high.true_positives <= check.high_or_medium.true_positives
    domain_total = check.high_by_registrable_domain
    assert (
        domain_total.true_positives + domain_total.false_negatives
        == check.real_lookalike_registrable_domain_names
    )


def test_out_of_fold_checks_judge_every_reviewed_name_with_both_models(fine_tuned_folder: Path) -> None:
    record = _metadata(fine_tuned_folder).fine_tuning
    assert record is not None

    comparison = record.out_of_fold

    assert comparison.base.model_version == TRAINED_RISK_MODEL_VERSION
    assert comparison.fine_tuned.model_version == FINE_TUNED_RISK_MODEL_VERSION
    for check in (comparison.base, comparison.fine_tuned):
        _assert_counts_add_up(check, names=24, real=12)
        assert check.registrable_domain_names == 24


def test_the_holdout_check_judges_only_the_held_out_reviews(fine_tuned_folder: Path) -> None:
    record = _metadata(fine_tuned_folder).fine_tuning
    assert record is not None

    comparison = record.holdout

    assert comparison is not None
    assert comparison.held_out == "The early reviews, judged by a model fine-tuned on the others"
    for check in (comparison.base, comparison.fine_tuned):
        _assert_counts_add_up(check, names=12, real=6)


def test_the_report_prints_both_checks_for_both_models(fine_tuning_report: RiskModelTrainingReport) -> None:
    lines = fine_tuning_report.describe().splitlines()

    assert lines[0].startswith(f"{FINE_TUNED_RISK_MODEL_VERSION} written to")
    assert any(line.startswith(f"fine-tuned from {TRAINED_RISK_MODEL_VERSION} on ") for line in lines)
    assert any(line.startswith("out of fold: ") for line in lines)
    assert any(line.startswith("holdout: The early reviews") for line in lines)
    assert "not learned from, but checked: 4 reviewed names found brand_own, catch_all, supplier" in lines
    checks = [line.strip() for line in lines if line.startswith("  ")]
    assert [check.split(":")[0] for check in checks] == [
        TRAINED_RISK_MODEL_VERSION,
        FINE_TUNED_RISK_MODEL_VERSION,
        TRAINED_RISK_MODEL_VERSION,
        FINE_TUNED_RISK_MODEL_VERSION,
    ]
    assert all("PR-AUC" in check and "HIGH or MEDIUM precision" in check for check in checks)


def test_no_holdout_check_without_both_verdicts_held_out(
    tmp_path: Path, fine_tuner: RiskModelFineTuner, folders: tuple[Path, Path]
) -> None:
    training_folder, base_folder = folders
    false_alarms_only = tuple(
        review for review in _reviews("early-") if review.verdict is ReviewVerdict.FALSE_ALARM
    )

    fine_tuner.fine_tune(
        base_folder, training_folder, _live_names(holdout_reviews=false_alarms_only), tmp_path
    )

    record = _metadata(tmp_path).fine_tuning
    assert record is not None
    assert record.holdout is None
    assert record.out_of_fold.base.names == 18


def test_fine_tuning_needs_both_verdicts(
    tmp_path: Path, fine_tuner: RiskModelFineTuner, folders: tuple[Path, Path]
) -> None:
    training_folder, base_folder = folders
    real_only = tuple(review for review in _reviews("") if review.verdict is ReviewVerdict.REAL_LOOKALIKE)
    live_names = dataclasses.replace(_live_names(holdout_reviews=()), reviews=real_only)

    with pytest.raises(ConfigurationError, match="false alarms"):
        fine_tuner.fine_tune(base_folder, training_folder, live_names, tmp_path)


def test_fine_tuning_needs_the_base_models_training_files(
    tmp_path: Path, fine_tuner: RiskModelFineTuner, folders: tuple[Path, Path]
) -> None:
    other_training_folder = write_training_folder(tmp_path / "training", with_feed_names=False)

    with pytest.raises(ConfigurationError, match="not the ones"):
        fine_tuner.fine_tune(folders[1], other_training_folder, _live_names(), tmp_path / "model")


def test_fine_tuning_needs_a_readable_base_model(tmp_path: Path, fine_tuner: RiskModelFineTuner) -> None:
    with pytest.raises(ConfigurationError, match="base risk model"):
        fine_tuner.fine_tune(tmp_path / "missing", tmp_path, _live_names(), tmp_path / "model")


def test_reviewed_names_are_not_also_used_as_ordinary_names(
    tmp_path: Path, fine_tuner: RiskModelFineTuner, folders: tuple[Path, Path]
) -> None:
    training_folder, base_folder = folders
    reviewed_names = tuple(review.domain_name for review in _reviews(""))
    live_names = dataclasses.replace(_live_names(), ordinary_names=reviewed_names)

    fine_tuner.fine_tune(base_folder, training_folder, live_names, tmp_path)

    record = _metadata(tmp_path).fine_tuning
    assert record is not None
    assert record.ordinary_names == 0


def test_settings_need_at_least_two_folds() -> None:
    with pytest.raises(InvalidValueError):
        RiskModelFineTuningSettings(fold_count=1)


def test_settings_never_leave_out_real_lookalikes() -> None:
    with pytest.raises(InvalidValueError, match="false-alarm"):
        RiskModelFineTuningSettings(left_out_findings=frozenset({ReviewFinding.SQUAT}))


def test_left_out_reviews_are_judged_but_never_learned_from(
    tmp_path: Path, fine_tuner: RiskModelFineTuner, folders: tuple[Path, Path], fine_tuned_folder: Path
) -> None:
    training_folder, base_folder = folders
    live_names = _live_names()

    def without_brand_own(reviews: tuple[CandidateReview, ...]) -> tuple[CandidateReview, ...]:
        return tuple(review for review in reviews if review.finding is not ReviewFinding.BRAND_OWN)

    fine_tuner.fine_tune(
        base_folder,
        training_folder,
        dataclasses.replace(
            live_names,
            reviews=without_brand_own(live_names.reviews),
            holdout_reviews=without_brand_own(live_names.holdout_reviews),
        ),
        tmp_path,
    )

    model_text = (fine_tuned_folder / MODEL_FILE_NAME).read_text(encoding="utf-8")
    assert (tmp_path / MODEL_FILE_NAME).read_text(encoding="utf-8") == model_text
    record = _metadata(fine_tuned_folder).fine_tuning
    assert record is not None
    assert record.out_of_fold.fine_tuned.names == 24


def test_hold_out_backfill_holds_out_reviews_of_candidates_only_the_backfill_saw() -> None:
    stream_review, backfill_review, both_review, unknown_review = (
        _review(f"{word}-examplebank.test", ReviewFinding.IMPERSONATION)
        for word in ("stream", "backfill", "both", "unknown")
    )
    early = datetime(2026, 11, 28, 3, 0, tzinfo=UTC)
    candidates = [
        make_candidate("stream-examplebank.test"),
        dataclasses.replace(
            make_candidate("backfill-examplebank.test"),
            first_seen_at=early,
            last_seen_at=early,
            sources=frozenset({SightingSource.CERTIFICATE_BACKFILL}),
        ),
        dataclasses.replace(
            make_candidate("both-examplebank.test"),
            first_seen_at=early,
            sources=frozenset({SightingSource.CERTIFICATE_BACKFILL, SightingSource.CERTIFICATE_STREAM}),
        ),
    ]

    live_names = LiveTrainingNames.hold_out_backfill(
        [stream_review, backfill_review, both_review, unknown_review], candidates, _ordinary_names()
    )

    assert live_names.holdout_reviews == (backfill_review,)
    assert live_names.reviews == (stream_review, both_review, unknown_review)
    assert "(2026-11-28 to 2026-11-28)" in live_names.holdout_description
    assert live_names.ordinary_names == _ordinary_names()


def test_settings_need_a_per_domain_cap_and_a_gate() -> None:
    with pytest.raises(InvalidValueError):
        RiskModelFineTuningSettings(ordinary_names_per_domain_limit=0)
    with pytest.raises(InvalidValueError):
        RiskModelFineTuningSettings(max_deep_recall_drop_points=-1.0)


def test_ordinary_names_the_lookalike_rules_flag_now_are_never_taken_as_legitimate(
    tmp_path: Path,
    fictional_risk_features: RiskFeatures,
    fictional_public_suffix_list: PublicSuffixList,
    folders: tuple[Path, Path],
) -> None:
    training_folder, base_folder = folders
    missed_today = DomainName.parse("examplbanklogin.test")
    fine_tuner = RiskModelFineTuner(
        FICTIONAL_BRANDS,
        fictional_risk_features,
        fictional_public_suffix_list,
        FakeClock(),
        SMALL_FINE_TUNING,
        lookalike_detector=_ListedNameDetector(frozenset({missed_today})),
    )
    plain_names = _ordinary_names()[:9]
    live_names = dataclasses.replace(_live_names(), ordinary_names=(missed_today, *plain_names))

    fine_tuner.fine_tune(base_folder, training_folder, live_names, tmp_path)

    record = _metadata(tmp_path).fine_tuning
    assert record is not None
    assert record.ordinary_names == len(plain_names)


def test_at_most_two_ordinary_names_come_from_one_registrable_domain_name(
    tmp_path: Path, fine_tuner: RiskModelFineTuner, folders: tuple[Path, Path]
) -> None:
    training_folder, base_folder = folders
    one_platform = tuple(DomainName.parse(f"site{index}.orchard.test") for index in range(10))
    live_names = dataclasses.replace(
        _live_names(), ordinary_names=(*one_platform, DomainName.parse("grove.test"))
    )

    fine_tuner.fine_tune(base_folder, training_folder, live_names, tmp_path)

    record = _metadata(tmp_path).fine_tuning
    assert record is not None
    assert record.ordinary_names == RiskModelFineTuningSettings().ordinary_names_per_domain_limit + 1


def _deep_name_reviews() -> tuple[CandidateReview, ...]:
    return (
        *_reviews(""),
        *(
            _review(f"login.examplebank-verify{index}.test", ReviewFinding.IMPERSONATION)
            for index in range(40, 44)
        ),
        *(
            _review(f"login.examplebank-verify{index}.test", ReviewFinding.UNRELATED_OWNER)
            for index in range(10, 40)
        ),
    )


def test_a_recipe_that_loses_deep_real_lookalikes_out_of_fold_is_refused(
    tmp_path: Path, fine_tuner: RiskModelFineTuner, folders: tuple[Path, Path]
) -> None:
    training_folder, base_folder = folders
    live_names = dataclasses.replace(
        _live_names(holdout_reviews=()), reviews=_deep_name_reviews(), ordinary_names=()
    )

    with pytest.raises(ConfigurationError, match="loses deep real lookalikes"):
        fine_tuner.fine_tune(base_folder, training_folder, live_names, tmp_path / "model")

    assert not (tmp_path / "model").exists()


def test_the_deep_name_gate_lets_a_recipe_through_within_its_allowance(
    tmp_path: Path,
    fictional_risk_features: RiskFeatures,
    fictional_public_suffix_list: PublicSuffixList,
    folders: tuple[Path, Path],
) -> None:
    training_folder, base_folder = folders
    fine_tuner = RiskModelFineTuner(
        FICTIONAL_BRANDS,
        fictional_risk_features,
        fictional_public_suffix_list,
        FakeClock(),
        dataclasses.replace(SMALL_FINE_TUNING, max_deep_recall_drop_points=100.0),
    )
    live_names = dataclasses.replace(
        _live_names(holdout_reviews=()), reviews=_deep_name_reviews(), ordinary_names=()
    )

    fine_tuner.fine_tune(base_folder, training_folder, live_names, tmp_path)

    assert (tmp_path / MODEL_FILE_NAME).is_file()


def test_the_holdout_check_never_learns_a_registrable_domain_name_the_holdout_has(
    tmp_path: Path, fine_tuner: RiskModelFineTuner, folders: tuple[Path, Path]
) -> None:
    training_folder, base_folder = folders
    holdout_reviews = _reviews("early-")
    siblings = tuple(
        dataclasses.replace(review, domain_name=DomainName.parse(f"login.{review.domain_name.value}"))
        for review in holdout_reviews
        if review.verdict is ReviewVerdict.REAL_LOOKALIKE
    )
    false_alarms = tuple(review for review in _reviews("") if review.verdict is ReviewVerdict.FALSE_ALARM)
    live_names = dataclasses.replace(
        _live_names(holdout_reviews=holdout_reviews), reviews=(*siblings, *false_alarms)
    )

    fine_tuner.fine_tune(base_folder, training_folder, live_names, tmp_path)

    record = _metadata(tmp_path).fine_tuning
    assert record is not None
    assert record.holdout is None
    assert record.out_of_fold.base.real_lookalike_names == 2 * len(siblings)


def test_ordinary_weights_take_the_real_lookalikes_shares_by_label_count() -> None:
    weights = match_label_count_shares(
        np.array([1.0, 1.0, 1.0, 1.0]),
        np.array([2, 2, 3, 6], dtype=np.float32),
        target_weights=np.array([1.0, 3.0]),
        target_label_counts=np.array([2, 5], dtype=np.float32),
        total=8.0,
    )

    assert weights.tolist() == [1.0, 1.0, 0.0, 6.0]


def test_a_label_count_share_the_ordinary_names_lack_is_left_out() -> None:
    weights = match_label_count_shares(
        np.array([1.0, 3.0]),
        np.array([2, 2], dtype=np.float32),
        target_weights=np.array([1.0, 1.0]),
        target_label_counts=np.array([2, 4], dtype=np.float32),
        total=4.0,
    )

    assert weights.tolist() == [0.5, 1.5]


def test_without_real_lookalikes_ordinary_weights_are_only_rescaled() -> None:
    weights = match_label_count_shares(
        np.array([1.0, 3.0]),
        np.array([2, 4], dtype=np.float32),
        target_weights=np.zeros(0, dtype=np.float64),
        target_label_counts=np.zeros(0, dtype=np.float32),
        total=2.0,
    )

    assert weights.tolist() == [0.5, 1.5]


def test_false_alarms_take_the_real_lookalikes_shares_by_label_count() -> None:
    weights = weigh_reviewed_names(
        np.array([0, 1, 2, 3, 4, 5], dtype=np.int64),
        np.array([True, True, False, False, False, False]),
        np.array([2, 3, 2, 3, 3, 3], dtype=np.float32),
    )

    assert weights.tolist() == pytest.approx([1.0, 1.0, 2.0, 2 / 3, 2 / 3, 2 / 3])


def test_reviewed_names_of_one_registrable_domain_name_share_its_weight() -> None:
    weights = weigh_reviewed_names(
        np.array([0, 0, 1, 2], dtype=np.int64),
        np.array([True, True, False, False]),
        np.array([2, 2, 2, 2], dtype=np.float32),
    )

    assert weights.tolist() == pytest.approx([0.5, 0.5, 1.0, 1.0])


def test_false_alarms_deeper_than_any_real_lookalike_are_not_learned_from() -> None:
    weights = weigh_reviewed_names(
        np.array([0, 1, 2], dtype=np.int64),
        np.array([True, False, False]),
        np.array([2, 2, 4], dtype=np.float32),
    )

    assert weights.tolist() == pytest.approx([1.0, 2.0, 0.0])
