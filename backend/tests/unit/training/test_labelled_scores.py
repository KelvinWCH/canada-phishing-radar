import numpy as np
import pytest
from numpy.typing import NDArray

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.training.labelled_scores import LabelledScores
from phishing_radar.training.models.confusion_counts import ConfusionCounts

LABELS = np.array([True, True, False, True, False, False, False, False])
SCORES = np.array([0.95, 0.9, 0.8, 0.7, 0.4, 0.3, 0.2, 0.1])


def test_perfect_separation_scores_one_everywhere() -> None:
    metrics = LabelledScores(np.array([True, True, False, False]), np.array([0.9, 0.8, 0.2, 0.1])).measure()

    assert metrics.pr_auc == 1.0
    assert metrics.roc_auc == 1.0
    assert metrics.precision_at_100 == 0.5
    assert metrics.recall_at_precision_90 == 1.0
    assert metrics.brier == pytest.approx(0.025)


def test_metrics_of_an_imperfect_ranking() -> None:
    metrics = LabelledScores(LABELS, SCORES).measure()

    assert metrics.roc_auc == pytest.approx(14 / 15, abs=1e-4)
    assert metrics.recall_at_precision_90 == pytest.approx(2 / 3, abs=1e-4)
    assert metrics.pr_auc == pytest.approx((1 + 1 + 3 / 4) / 3, abs=1e-4)


def test_threshold_for_precision_catches_the_most_phishing_with_the_fewest_flags() -> None:
    scores = LabelledScores(LABELS, SCORES)

    assert scores.find_threshold_for_precision(0.9) == 0.9
    assert scores.find_threshold_for_precision(0.7) == 0.7
    assert scores.find_threshold_for_precision(0.3) == 0.7


def test_threshold_is_none_when_no_threshold_reaches_the_precision() -> None:
    scores = LabelledScores(np.array([False, True]), np.array([0.9, 0.1]))

    assert scores.find_threshold_for_precision(0.9) is None


def test_measure_at_threshold_gives_precision_and_recall() -> None:
    scores = LabelledScores(LABELS, SCORES)

    assert scores.measure_at_threshold(0.7) == (0.75, 1.0)
    assert scores.measure_at_threshold(0.99) == (1.0, 0.0)


def test_count_at_threshold_sorts_every_name_into_one_cell() -> None:
    counts = LabelledScores(LABELS, SCORES).count_at_threshold(0.7)

    assert counts == ConfusionCounts(true_positives=3, false_positives=1, false_negatives=0, true_negatives=4)


def test_count_at_threshold_flags_a_score_equal_to_the_threshold() -> None:
    counts = LabelledScores(LABELS, SCORES).count_at_threshold(0.8)

    assert counts.true_positives + counts.false_positives == 3


def test_count_at_threshold_above_every_score_flags_nothing() -> None:
    counts = LabelledScores(LABELS, SCORES).count_at_threshold(0.99)

    assert counts == ConfusionCounts(true_positives=0, false_positives=0, false_negatives=3, true_negatives=5)


@pytest.mark.parametrize("threshold", [0.05, 0.2, 0.35, 0.75, 0.9, 0.95])
def test_counts_give_back_the_precision_and_recall_at_the_same_threshold(threshold: float) -> None:
    scores = LabelledScores(LABELS, SCORES)
    counts = scores.count_at_threshold(threshold)
    flagged_count = counts.true_positives + counts.false_positives

    precision, recall = scores.measure_at_threshold(threshold)

    assert precision == round(counts.true_positives / flagged_count, 4)
    assert recall == round(counts.true_positives / (counts.true_positives + counts.false_negatives), 4)
    assert sum((flagged_count, counts.false_negatives, counts.true_negatives)) == len(LABELS)


def test_confusion_counts_cannot_be_negative() -> None:
    with pytest.raises(InvalidValueError):
        ConfusionCounts(true_positives=1, false_positives=-1, false_negatives=0, true_negatives=0)


def test_pr_curve_has_at_most_the_points_asked_for_with_recall_ascending() -> None:
    generator = np.random.default_rng(7)
    labels = generator.random(1000) < 0.3
    scores = np.clip(labels * 0.3 + generator.random(1000) * 0.7, 0.0, 1.0)

    curve = LabelledScores(labels, scores).build_pr_curve(200)

    assert len(curve) <= 200
    recalls = [point.recall for point in curve]
    assert recalls == sorted(recalls)
    assert recalls[-1] == 1.0


def test_calibration_bins_leave_out_empty_bins() -> None:
    bins = LabelledScores(LABELS, SCORES).build_calibration_bins(10)

    assert [bin_.count for bin_ in bins] == [1, 1, 1, 1, 1, 1, 2]
    assert sum(bin_.count for bin_ in bins) == len(LABELS)
    assert bins[-1].predicted == pytest.approx(0.925)
    assert bins[-1].observed == 1.0


@pytest.mark.parametrize(
    ("labels", "scores"),
    [
        (np.array([True, True]), np.array([0.1, 0.2])),
        (np.array([False, False]), np.array([0.1, 0.2])),
        (np.array([True, False]), np.array([0.1])),
    ],
)
def test_needs_both_classes_and_matching_lengths(
    labels: NDArray[np.bool_], scores: NDArray[np.float64]
) -> None:
    with pytest.raises(InvalidValueError):
        LabelledScores(labels, scores)
