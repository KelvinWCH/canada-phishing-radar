from dataclasses import dataclass

from phishing_radar.common.models.errors import InvalidValueError


@dataclass(frozen=True, slots=True, kw_only=True)
class ConfusionCounts:
    """How one threshold sorts a set of names."""

    true_positives: int
    false_positives: int
    false_negatives: int
    true_negatives: int

    def __post_init__(self) -> None:
        counts = (self.true_positives, self.false_positives, self.false_negatives, self.true_negatives)
        if min(counts) < 0:
            raise InvalidValueError("confusion counts can't be negative")

    @property
    def total(self) -> int:
        return self.true_positives + self.false_positives + self.false_negatives + self.true_negatives

    @property
    def precision(self) -> float | None:
        return _share(self.true_positives, self.true_positives + self.false_positives)

    @property
    def recall(self) -> float | None:
        return _share(self.true_positives, self.true_positives + self.false_negatives)

    @property
    def accuracy(self) -> float | None:
        return _share(self.true_positives + self.true_negatives, self.total)

    @property
    def false_positive_rate(self) -> float | None:
        return _share(self.false_positives, self.false_positives + self.true_negatives)


def _share(part: int, whole: int) -> float | None:
    return part / whole if whole else None
