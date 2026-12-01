from typing import Final

from captures.capture_errors import DeadlineReachedError, InvalidValueError
from captures.clock import Clock

MILLISECONDS_PER_SECOND: Final = 1000.0
MIN_STEP_SECONDS: Final = 0.05


class Deadline:
    """A moment, measured on a monotonic clock, by which the capture must be finished."""

    def __init__(self, *, clock: Clock, seconds: float) -> None:
        if seconds <= 0:
            raise InvalidValueError(f"a deadline needs a positive number of seconds, not {seconds}")
        self._clock = clock
        self._expires_at = clock.monotonic_seconds() + seconds

    def remaining_seconds(self) -> float:
        return max(0.0, self._expires_at - self._clock.monotonic_seconds())

    @property
    def has_passed(self) -> bool:
        return self.remaining_seconds() <= 0.0

    def step_timeout_milliseconds(self, *, reserve_seconds: float, cap_seconds: float | None = None) -> float:
        budget_seconds = self.remaining_seconds() - reserve_seconds
        if cap_seconds is not None:
            budget_seconds = min(budget_seconds, cap_seconds)
        if budget_seconds < MIN_STEP_SECONDS:
            raise DeadlineReachedError("no time left for this step")
        return budget_seconds * MILLISECONDS_PER_SECOND
