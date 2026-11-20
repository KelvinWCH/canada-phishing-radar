import pytest

from phishing_radar.common.models.errors import ConfigurationError, RateLimitedError
from phishing_radar.evidence.request_budget import RequestBudget
from tests.fakes.fake_clock import FakeClock


def test_spend_allows_the_budget_then_refuses_until_the_window_slides() -> None:
    clock = FakeClock()
    budget = RequestBudget(clock, max_request_count=2, window_seconds=60)

    budget.spend()
    clock.advance(30)
    budget.spend()
    with pytest.raises(RateLimitedError):
        budget.spend()

    clock.advance(30)
    budget.spend()
    with pytest.raises(RateLimitedError):
        budget.spend()


def test_refused_requests_are_not_counted() -> None:
    clock = FakeClock()
    budget = RequestBudget(clock, max_request_count=1, window_seconds=60)
    budget.spend()
    for _ in range(5):
        with pytest.raises(RateLimitedError):
            budget.spend()

    clock.advance(60)
    budget.spend()


def test_pause_refuses_every_request_until_it_ends() -> None:
    clock = FakeClock()
    budget = RequestBudget(clock, max_request_count=100, window_seconds=60)

    budget.pause(120)
    clock.advance(119)
    with pytest.raises(RateLimitedError):
        budget.spend()

    clock.advance(1)
    budget.spend()


@pytest.mark.parametrize(("max_request_count", "window_seconds"), [(0, 60), (1, 0), (1, -5)])
def test_budget_rejects_impossible_settings(max_request_count: int, window_seconds: float) -> None:
    with pytest.raises(ConfigurationError):
        RequestBudget(FakeClock(), max_request_count=max_request_count, window_seconds=window_seconds)
