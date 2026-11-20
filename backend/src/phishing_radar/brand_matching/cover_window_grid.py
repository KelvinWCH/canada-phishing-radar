from collections.abc import Sequence
from dataclasses import dataclass

from phishing_radar.brand_matching.clip_screenshot_embedder import CoverBox
from phishing_radar.brand_matching.models.resemblance_map import MAX_GRID_SIDE
from phishing_radar.common.models.errors import InvalidValueError


@dataclass(frozen=True, slots=True, kw_only=True)
class CoverWindowGrid:
    """A grid of ``column_count`` by ``row_count`` cells over a page, and square windows that slide over it.

    Each window covers ``window_side`` by ``window_side`` cells, and the windows step one cell at a time, so
    each cell sits under one to ``window_side`` squared of them. Covering one small cell barely moves a CLIP
    similarity; covering a few cells at once changes the page enough to show, and sliding the windows keeps
    the map as fine as the cells. A cell's similarity drop is the mean drop of the windows over it.
    """

    column_count: int
    row_count: int
    window_side: int

    def __post_init__(self) -> None:
        for name, count in (("column_count", self.column_count), ("row_count", self.row_count)):
            if not 1 <= count <= MAX_GRID_SIDE:
                raise InvalidValueError(f"{name} must be from 1 to {MAX_GRID_SIDE}, got {count}")
        if not 1 <= self.window_side <= min(self.column_count, self.row_count):
            raise InvalidValueError("a cover window must fit in the grid")

    @property
    def cell_count(self) -> int:
        return self.column_count * self.row_count

    def find_boxes(self) -> list[CoverBox]:
        return [
            (
                column / self.column_count,
                row / self.row_count,
                (column + self.window_side) / self.column_count,
                (row + self.window_side) / self.row_count,
            )
            for row, column in self._window_corners()
        ]

    def spread_drops(self, window_drops: Sequence[float]) -> tuple[float, ...]:
        corners = self._window_corners()
        if len(window_drops) != len(corners):
            raise InvalidValueError(f"expected {len(corners)} window drops, got {len(window_drops)}")
        totals = [0.0] * self.cell_count
        counts = [0] * self.cell_count
        for (top_row, left_column), drop in zip(corners, window_drops, strict=True):
            for row in range(top_row, top_row + self.window_side):
                for column in range(left_column, left_column + self.window_side):
                    totals[row * self.column_count + column] += drop
                    counts[row * self.column_count + column] += 1
        return tuple(total / count for total, count in zip(totals, counts, strict=True))

    def _window_corners(self) -> list[tuple[int, int]]:
        return [
            (row, column)
            for row in range(self.row_count - self.window_side + 1)
            for column in range(self.column_count - self.window_side + 1)
        ]
