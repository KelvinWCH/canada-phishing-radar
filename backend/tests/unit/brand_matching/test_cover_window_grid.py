import pytest

from phishing_radar.brand_matching.cover_window_grid import CoverWindowGrid
from phishing_radar.common.models.errors import InvalidValueError

GRID = CoverWindowGrid(column_count=3, row_count=2, window_side=2)


def test_windows_slide_one_cell_at_a_time_row_by_row() -> None:
    assert GRID.find_boxes() == [
        (0.0, 0.0, 2 / 3, 1.0),
        (1 / 3, 0.0, 1.0, 1.0),
    ]


def test_each_cell_gets_the_mean_drop_of_the_windows_over_it() -> None:
    assert GRID.spread_drops([0.06, 0.02]) == pytest.approx((0.06, 0.04, 0.02, 0.06, 0.04, 0.02))


def test_one_cell_windows_give_each_cell_its_own_drop() -> None:
    grid = CoverWindowGrid(column_count=2, row_count=2, window_side=1)

    assert grid.spread_drops([0.1, 0.2, 0.3, 0.4]) == (0.1, 0.2, 0.3, 0.4)
    assert grid.cell_count == 4


def test_one_drop_is_needed_per_window() -> None:
    with pytest.raises(InvalidValueError, match="expected 2 window drops"):
        GRID.spread_drops([0.1])


@pytest.mark.parametrize(
    ("column_count", "row_count", "window_side"),
    [(0, 2, 1), (33, 2, 1), (3, 2, 3), (3, 2, 0)],
)
def test_windows_must_fit_a_grid_of_a_usable_size(
    column_count: int, row_count: int, window_side: int
) -> None:
    with pytest.raises(InvalidValueError):
        CoverWindowGrid(column_count=column_count, row_count=row_count, window_side=window_side)
