import pytest

from captures.capture_errors import DeadlineReachedError, InvalidValueError
from captures.deadline import Deadline
from tests.fakes import FakeClock


def test_remaining_seconds_count_down_and_stop_at_zero() -> None:
    clock = FakeClock()
    deadline = Deadline(clock=clock, seconds=30)

    clock.advance(12)
    assert deadline.remaining_seconds() == pytest.approx(18)
    assert not deadline.has_passed

    clock.advance(40)
    assert deadline.remaining_seconds() == 0
    assert deadline.has_passed


def test_step_timeout_keeps_the_reserve_for_later_steps() -> None:
    clock = FakeClock()
    deadline = Deadline(clock=clock, seconds=30)

    assert deadline.step_timeout_milliseconds(reserve_seconds=8) == pytest.approx(22_000)


def test_step_timeout_is_capped() -> None:
    deadline = Deadline(clock=FakeClock(), seconds=30)

    assert deadline.step_timeout_milliseconds(reserve_seconds=5, cap_seconds=2) == pytest.approx(2_000)


def test_step_timeout_is_never_zero_because_playwright_reads_zero_as_forever() -> None:
    clock = FakeClock()
    deadline = Deadline(clock=clock, seconds=30)
    clock.advance(21.99)

    with pytest.raises(DeadlineReachedError):
        deadline.step_timeout_milliseconds(reserve_seconds=8)


@pytest.mark.parametrize("seconds", [0, -1])
def test_deadline_needs_a_positive_duration(seconds: float) -> None:
    with pytest.raises(InvalidValueError):
        Deadline(clock=FakeClock(), seconds=seconds)
