from collections.abc import Callable

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.http.request_policy import DEFAULT_USER_AGENT, RequestPolicy


def test_default_user_agent_is_generic() -> None:
    assert RequestPolicy().user_agent == DEFAULT_USER_AGENT == "PhishingRadar/0.1"


def test_retry_delay_doubles_from_the_first_delay() -> None:
    policy = RequestPolicy(first_retry_delay_seconds=1.0, max_retry_delay_seconds=30.0)

    delays = [policy.retry_delay_seconds(retry_number, jitter_ratio=1.0) for retry_number in (1, 2, 3, 4)]

    assert delays == [1.0, 2.0, 4.0, 8.0]


def test_retry_delay_stops_growing_at_the_maximum() -> None:
    policy = RequestPolicy(first_retry_delay_seconds=1.0, max_retry_delay_seconds=5.0)

    assert policy.retry_delay_seconds(10, jitter_ratio=1.0) == 5.0
    assert policy.retry_delay_seconds(100_000, jitter_ratio=1.0) == 5.0


def test_jitter_picks_between_half_and_all_of_the_delay() -> None:
    policy = RequestPolicy(first_retry_delay_seconds=2.0)

    assert policy.retry_delay_seconds(1, jitter_ratio=0.0) == 1.0
    assert policy.retry_delay_seconds(1, jitter_ratio=0.5) == 1.5
    assert policy.retry_delay_seconds(1, jitter_ratio=7.0) == 2.0


@given(
    retry_number=st.integers(min_value=-5, max_value=10_000),
    jitter_ratio=st.floats(min_value=-1.0, max_value=2.0),
)
def test_retry_delay_always_stays_within_the_configured_range(retry_number: int, jitter_ratio: float) -> None:
    policy = RequestPolicy(first_retry_delay_seconds=0.5, max_retry_delay_seconds=20.0)

    delay_seconds = policy.retry_delay_seconds(retry_number, jitter_ratio=jitter_ratio)

    assert 0.25 <= delay_seconds <= 20.0


@pytest.mark.parametrize(
    "make_policy",
    [
        lambda: RequestPolicy(max_attempt_count=0),
        lambda: RequestPolicy(connect_timeout_seconds=0.0),
        lambda: RequestPolicy(read_timeout_seconds=float("nan")),
        lambda: RequestPolicy(max_download_seconds=float("inf")),
        lambda: RequestPolicy(first_retry_delay_seconds=10.0, max_retry_delay_seconds=5.0),
        lambda: RequestPolicy(max_retry_after_seconds=-1.0),
        lambda: RequestPolicy(user_agent=""),
        lambda: RequestPolicy(user_agent="Bot\r\nX-Extra: 1"),
        lambda: RequestPolicy(user_agent="Bøt/1.0"),
        lambda: RequestPolicy(
            redirect_host_names_by_host={"feed.example.com": frozenset({"https://cdn.example.com"})}
        ),
        lambda: RequestPolicy(
            redirect_host_names_by_host={"feed.example.com": frozenset({"CDN.example.com"})}
        ),
        lambda: RequestPolicy(redirect_host_names_by_host={"feed.example.com": frozenset({"localhost"})}),
        lambda: RequestPolicy(
            redirect_host_names_by_host={"Feed.example.com": frozenset({"cdn.example.com"})}
        ),
    ],
    ids=[
        "no attempts",
        "zero connect timeout",
        "nan read timeout",
        "infinite download time",
        "first delay over maximum",
        "negative retry-after cap",
        "empty user agent",
        "header injection in user agent",
        "non-ascii user agent",
        "redirect host with a scheme",
        "redirect host in capitals",
        "redirect host without a dot",
        "requested host in capitals",
    ],
)
def test_policy_rejects_unusable_settings(make_policy: Callable[[], RequestPolicy]) -> None:
    with pytest.raises(ConfigurationError):
        make_policy()
