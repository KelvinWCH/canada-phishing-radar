import math

import pytest

from phishing_radar.common.models.errors import (
    MAX_RATE_LIMIT_PAUSE_SECONDS,
    RateLimitedError,
    SourceUnavailableError,
)


@pytest.mark.parametrize(
    ("retry_after_seconds", "expected_pause_seconds"),
    [
        (None, 600.0),
        (30.0, 600.0),
        (3600.0, 3600.0),
        (10 * MAX_RATE_LIMIT_PAUSE_SECONDS, MAX_RATE_LIMIT_PAUSE_SECONDS),
        (math.inf, 600.0),
        (math.nan, 600.0),
        (-5.0, 600.0),
    ],
)
def test_a_rate_limit_pauses_for_the_longer_wait_up_to_a_day(
    retry_after_seconds: float | None, expected_pause_seconds: float
) -> None:
    error = RateLimitedError("HTTP 429", retry_after_seconds=retry_after_seconds)

    assert error.pause_seconds(min_seconds=600.0) == expected_pause_seconds


def test_a_rate_limit_keeps_only_a_usable_retry_after() -> None:
    assert RateLimitedError("HTTP 429", retry_after_seconds=7.0).retry_after_seconds == 7.0
    assert RateLimitedError("HTTP 429", retry_after_seconds=math.nan).retry_after_seconds is None
    assert RateLimitedError("HTTP 429").retry_after_seconds is None
    assert isinstance(RateLimitedError("HTTP 429"), SourceUnavailableError)
