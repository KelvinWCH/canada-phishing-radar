import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.training.models.confusion_counts import ConfusionCounts

COUNTS = ConfusionCounts(true_positives=6, false_positives=2, false_negatives=4, true_negatives=8)


def test_total_adds_the_four_counts() -> None:
    assert COUNTS.total == 20


def test_precision_is_the_share_of_flagged_names_that_are_phishing() -> None:
    assert COUNTS.precision == pytest.approx(6 / 8)


def test_recall_is_the_share_of_phishing_names_flagged() -> None:
    assert COUNTS.recall == pytest.approx(6 / 10)


def test_accuracy_is_the_share_of_names_sorted_correctly() -> None:
    assert COUNTS.accuracy == pytest.approx(14 / 20)


def test_false_positive_rate_is_the_share_of_legitimate_names_flagged() -> None:
    assert COUNTS.false_positive_rate == pytest.approx(2 / 10)


def test_rates_are_none_when_there_is_nothing_to_divide_by() -> None:
    nothing = ConfusionCounts(true_positives=0, false_positives=0, false_negatives=0, true_negatives=0)

    assert nothing.precision is None
    assert nothing.recall is None
    assert nothing.accuracy is None
    assert nothing.false_positive_rate is None


def test_precision_is_none_when_nothing_is_flagged_but_recall_is_zero() -> None:
    unflagged = ConfusionCounts(true_positives=0, false_positives=0, false_negatives=3, true_negatives=5)

    assert unflagged.precision is None
    assert unflagged.recall == 0.0


def test_counts_cannot_be_negative() -> None:
    with pytest.raises(InvalidValueError):
        ConfusionCounts(true_positives=1, false_positives=0, false_negatives=-1, true_negatives=0)
