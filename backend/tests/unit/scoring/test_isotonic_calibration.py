import numpy as np
import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.scoring.isotonic_calibration import IsotonicCalibration


def test_fit_gives_non_decreasing_points_that_match_the_observed_rates() -> None:
    raw_scores = np.array([0.1, 0.2, 0.3, 0.4, 0.6, 0.7, 0.8, 0.9])
    labels = np.array([False, False, True, False, True, True, True, True])

    calibration = IsotonicCalibration.fit(raw_scores, labels)

    calibrated = calibration.apply(raw_scores)
    assert np.all(np.diff(calibrated) >= 0)
    assert calibrated[0] == 0.0
    assert calibrated[-1] == 1.0
    assert calibrated[2] == pytest.approx(0.5)


def test_apply_interpolates_between_points_and_clips_outside_them() -> None:
    calibration = IsotonicCalibration.from_points([0.2, 0.8], [0.1, 0.7])

    assert calibration.apply(np.array([0.0, 0.5, 1.0])).tolist() == pytest.approx([0.1, 0.4, 0.7])


def test_points_survive_a_round_trip() -> None:
    calibration = IsotonicCalibration.from_points([0.1, 0.5, 0.9], [0.0, 0.5, 1.0])

    assert (
        IsotonicCalibration.from_points(calibration.raw_scores, calibration.calibrated_scores) == calibration
    )


@pytest.mark.parametrize(
    ("raw_scores", "calibrated_scores"),
    [
        ([], []),
        ([0.1, 0.2], [0.5]),
        ([0.5, 0.4], [0.1, 0.2]),
        ([0.1, 0.2], [0.6, 0.5]),
        ([0.1, 1.2], [0.1, 0.2]),
    ],
)
def test_rejects_points_that_are_missing_decreasing_or_out_of_range(
    raw_scores: list[float], calibrated_scores: list[float]
) -> None:
    with pytest.raises(InvalidValueError):
        IsotonicCalibration.from_points(raw_scores, calibrated_scores)
