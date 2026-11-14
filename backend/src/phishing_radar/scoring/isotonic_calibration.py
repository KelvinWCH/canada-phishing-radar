from collections.abc import Sequence
from dataclasses import dataclass
from itertools import pairwise
from typing import Self

import numpy as np
from numpy.typing import NDArray
from sklearn.isotonic import IsotonicRegression

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_ratio


@dataclass(frozen=True, slots=True, kw_only=True)
class IsotonicCalibration:
    """A non-decreasing map from the model's raw probability to a calibrated one."""

    raw_scores: tuple[float, ...]
    calibrated_scores: tuple[float, ...]

    def __post_init__(self) -> None:
        if not self.raw_scores or len(self.raw_scores) != len(self.calibrated_scores):
            raise InvalidValueError("calibration needs one calibrated score per raw score, and at least one")
        for points in (self.raw_scores, self.calibrated_scores):
            for value in points:
                require_ratio(value, field_name="calibration point")
            if any(later < earlier for earlier, later in pairwise(points)):
                raise InvalidValueError("calibration points must never decrease")

    @classmethod
    def fit(cls, raw_scores: NDArray[np.float64], labels: NDArray[np.bool_]) -> Self:
        regression = IsotonicRegression(y_min=0.0, y_max=1.0, increasing=True, out_of_bounds="clip")
        regression.fit(raw_scores, labels.astype(np.float64))
        thresholds: NDArray[np.float64] = np.asarray(regression.X_thresholds_, dtype=np.float64)
        values: NDArray[np.float64] = np.asarray(regression.y_thresholds_, dtype=np.float64)
        return cls.from_points(thresholds.tolist(), values.tolist())

    @classmethod
    def from_points(cls, raw_scores: Sequence[float], calibrated_scores: Sequence[float]) -> Self:
        return cls(raw_scores=tuple(raw_scores), calibrated_scores=tuple(calibrated_scores))

    def apply(self, raw_scores: NDArray[np.float64]) -> NDArray[np.float64]:
        calibrated: NDArray[np.float64] = np.interp(raw_scores, self.raw_scores, self.calibrated_scores)
        return np.clip(calibrated, 0.0, 1.0)
