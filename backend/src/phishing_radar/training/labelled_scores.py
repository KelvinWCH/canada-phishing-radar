from dataclasses import dataclass
from typing import Final

import numpy as np
from numpy.typing import NDArray
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_ratio
from phishing_radar.training.models.confusion_counts import ConfusionCounts

TOP_COUNT: Final = 100
TARGET_PRECISION: Final = 0.9
METRIC_DECIMALS: Final = 4


@dataclass(frozen=True, slots=True, kw_only=True)
class RiskModelMetrics:
    """How well scores separate phishing from legitimate names on one split."""

    pr_auc: float
    roc_auc: float
    precision_at_100: float
    recall_at_precision_90: float
    brier: float

    def __post_init__(self) -> None:
        for field_name in ("pr_auc", "roc_auc", "precision_at_100", "recall_at_precision_90", "brier"):
            require_ratio(getattr(self, field_name), field_name=field_name)


@dataclass(frozen=True, slots=True, kw_only=True)
class PrecisionRecallPoint:
    """One point of the precision-recall curve."""

    recall: float
    precision: float


@dataclass(frozen=True, slots=True, kw_only=True)
class CalibrationBin:
    """Scores in one bin: their mean, the share that really was phishing, and how many there were."""

    predicted: float
    observed: float
    count: int


@dataclass(frozen=True, slots=True, kw_only=True)
class _Curve:
    """Precision and recall at every distinct score used as a threshold, highest threshold first."""

    thresholds: NDArray[np.float64]
    precisions: NDArray[np.float64]
    recalls: NDArray[np.float64]


class LabelledScores:
    """Scores for one split with the true labels (``True`` for phishing)."""

    def __init__(self, labels: NDArray[np.bool_], scores: NDArray[np.float64]) -> None:
        if labels.shape != scores.shape or labels.ndim != 1:
            raise InvalidValueError("labels and scores must be flat arrays of the same length")
        positive_count = int(labels.sum())
        if positive_count == 0 or positive_count == len(labels):
            raise InvalidValueError("a split needs both phishing and legitimate names to be measured")
        self._labels = labels
        self._scores = scores
        self._positive_count = positive_count
        self._curve = _build_curve(labels, scores, positive_count)

    def measure(self) -> RiskModelMetrics:
        order = np.argsort(-self._scores, kind="stable")
        top_labels = self._labels[order[:TOP_COUNT]]
        return RiskModelMetrics(
            pr_auc=_rounded(float(average_precision_score(self._labels, self._scores))),
            roc_auc=_rounded(float(roc_auc_score(self._labels, self._scores))),
            precision_at_100=_rounded(float(top_labels.mean())),
            recall_at_precision_90=_rounded(self._find_recall_at_precision(TARGET_PRECISION)),
            brier=_rounded(float(brier_score_loss(self._labels, np.clip(self._scores, 0.0, 1.0)))),
        )

    def find_threshold_for_precision(self, minimum_precision: float) -> float | None:
        reaching = np.nonzero(self._curve.precisions >= minimum_precision)[0]
        if len(reaching) == 0:
            return None
        best = reaching[np.argmax(self._curve.recalls[reaching])]
        return float(self._curve.thresholds[best])

    def measure_at_threshold(self, threshold: float) -> tuple[float, float]:
        counts = self.count_at_threshold(threshold)
        flagged_count = counts.true_positives + counts.false_positives
        precision = counts.true_positives / flagged_count if flagged_count else 1.0
        return _rounded(precision), _rounded(counts.true_positives / self._positive_count)

    def count_at_threshold(self, threshold: float) -> ConfusionCounts:
        flagged = self._scores >= threshold
        true_positive_count = int((flagged & self._labels).sum())
        false_positive_count = int(flagged.sum()) - true_positive_count
        return ConfusionCounts(
            true_positives=true_positive_count,
            false_positives=false_positive_count,
            false_negatives=self._positive_count - true_positive_count,
            true_negatives=len(self._labels) - self._positive_count - false_positive_count,
        )

    def build_pr_curve(self, max_points: int) -> list[PrecisionRecallPoint]:
        recalls = self._curve.recalls
        precisions = self._curve.precisions
        indexes = np.unique(np.linspace(0, len(recalls) - 1, num=min(max_points, len(recalls))).round())
        return [
            PrecisionRecallPoint(
                recall=_rounded(float(recalls[int(index)])), precision=_rounded(float(precisions[int(index)]))
            )
            for index in indexes
        ]

    def build_calibration_bins(self, bin_count: int) -> list[CalibrationBin]:
        bin_indexes = np.minimum(
            (np.clip(self._scores, 0.0, 1.0) * bin_count).astype(np.int64), bin_count - 1
        )
        bins: list[CalibrationBin] = []
        for bin_index in range(bin_count):
            in_bin = bin_indexes == bin_index
            count = int(in_bin.sum())
            if count:
                bins.append(
                    CalibrationBin(
                        predicted=_rounded(float(self._scores[in_bin].mean())),
                        observed=_rounded(float(self._labels[in_bin].mean())),
                        count=count,
                    )
                )
        return bins

    def _find_recall_at_precision(self, minimum_precision: float) -> float:
        reaching = self._curve.precisions >= minimum_precision
        return float(self._curve.recalls[reaching].max()) if reaching.any() else 0.0


def _build_curve(labels: NDArray[np.bool_], scores: NDArray[np.float64], positive_count: int) -> _Curve:
    order = np.argsort(-scores, kind="stable")
    sorted_scores = scores[order]
    sorted_labels = labels[order]
    true_positive_counts = np.cumsum(sorted_labels)
    flagged_counts = np.arange(1, len(sorted_scores) + 1)
    ends = np.append(np.nonzero(np.diff(sorted_scores))[0], len(sorted_scores) - 1)
    return _Curve(
        thresholds=sorted_scores[ends],
        precisions=(true_positive_counts[ends] / flagged_counts[ends]).astype(np.float64),
        recalls=(true_positive_counts[ends] / positive_count).astype(np.float64),
    )


def _rounded(value: float) -> float:
    return round(value, METRIC_DECIMALS)
