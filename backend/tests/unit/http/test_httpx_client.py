import dataclasses
import email.utils
import gzip
import hashlib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.common.models.errors import InvalidValueError, RateLimitedError, SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.http.httpx_client import MAX_REDIRECT_COUNT, HttpxClient
from phishing_radar.http.interfaces.http_client import HttpResponse
from phishing_radar.http.request_policy import RequestPolicy
from tests.fakes.fake_clock import FakeClock

URL = Url.parse("https://feed.example.com/feed.txt")
TEST_POLICY = RequestPolicy(
    max_attempt_count=3,
    first_retry_delay_seconds=1.0,
    max_retry_delay_seconds=8.0,
    max_retry_after_seconds=60.0,
)
VALIDATOR_HEADERS = {
    "Content-Type": "text/plain",
    "ETag": '"v1"',
    "Last-Modified": "Wed, 09 Dec 2026 04:00:00 GMT",
}

type Answer = httpx.Response | httpx.TransportError


class ScriptedServer:
    """Answers each request with the next scripted response or transport error, recording the requests."""

    def __init__(self, *answers: Answer) -> None:
        self._answers = list(answers)
        self.requests: list[httpx.Request] = []

    def add(self, *answers: Answer) -> None:
        self._answers.extend(answers)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self._answers.pop(0)
        if isinstance(answer, httpx.TransportError):
            raise answer
        stream = answer.stream
        if answer.is_stream_consumed and isinstance(stream, httpx.SyncByteStream):
            raw = b"".join(stream)
            return httpx.Response(answer.status_code, headers=answer.headers, stream=httpx.ByteStream(raw))
        return answer


@dataclass
class Harness:
    server: ScriptedServer
    client: HttpxClient
    clock: FakeClock
    sleeps: list[float]
    cache_folder: Path


def _harness(tmp_path: Path, *answers: Answer, policy: RequestPolicy = TEST_POLICY) -> Harness:
    server = ScriptedServer(*answers)
    clock = FakeClock()
    sleeps: list[float] = []
    cache_folder = tmp_path / "http-cache"
    client = HttpxClient(
        cache_folder=cache_folder,
        clock=clock,
        policy=policy,
        sleep=sleeps.append,
        transport=httpx.MockTransport(server.handle),
    )
    return Harness(server=server, client=client, clock=clock, sleeps=sleeps, cache_folder=cache_folder)


def _cache_file(harness: Harness) -> Path:
    return harness.cache_folder / hashlib.sha256(str(URL).encode("utf-8")).hexdigest()


def test_get_returns_the_body_and_content_type(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path, httpx.Response(200, content=b"hello", headers={"Content-Type": "text/plain"})
    )

    response = harness.client.get(URL, max_bytes=100)

    assert response == HttpResponse(url=URL, status_code=200, body=b"hello", content_type="text/plain")


def test_get_sends_a_generic_user_agent_and_the_callers_headers(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(200, content=b"{}"))

    harness.client.get(URL, max_bytes=100, headers={"Accept": "application/json"})

    (request,) = harness.server.requests
    assert request.url == "https://feed.example.com/feed.txt"
    assert request.headers["User-Agent"] == "PhishingRadar/0.1"
    assert request.headers["Accept"] == "application/json"
    assert "Cookie" not in request.headers
    assert "Authorization" not in request.headers


def test_not_found_is_returned_as_a_response(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(404, content=b"missing"))

    response = harness.client.get(URL, max_bytes=100)

    assert (response.status_code, response.body) == (404, b"missing")


def test_other_client_errors_raise_at_once_with_the_status_as_cause(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(403))

    with pytest.raises(SourceUnavailableError, match="HTTP 403") as caught:
        harness.client.get(URL, max_bytes=100)

    assert isinstance(caught.value.__cause__, httpx.HTTPStatusError)
    assert not isinstance(caught.value, RateLimitedError)
    assert len(harness.server.requests) == 1
    assert harness.sleeps == []


def test_server_errors_are_retried_with_growing_backoff(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(503), httpx.Response(502), httpx.Response(200, content=b"ok"))

    response = harness.client.get(URL, max_bytes=100)

    assert response.body == b"ok"
    first_wait, second_wait = harness.sleeps
    assert 0.5 <= first_wait <= 1.0
    assert 1.0 <= second_wait <= 2.0


def test_server_errors_give_up_after_the_last_attempt(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(500), httpx.Response(500), httpx.Response(500))

    with pytest.raises(SourceUnavailableError, match="after 3 attempts") as caught:
        harness.client.get(URL, max_bytes=100)

    assert isinstance(caught.value.__cause__, httpx.HTTPStatusError)
    assert len(harness.server.requests) == 3
    assert len(harness.sleeps) == 2


def test_timeouts_are_retried(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.ReadTimeout("simulated"), httpx.Response(200, content=b"ok"))

    assert harness.client.get(URL, max_bytes=100).body == b"ok"
    assert len(harness.sleeps) == 1


def test_repeated_connection_failures_raise_source_unavailable(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path,
        httpx.ConnectTimeout("simulated"),
        httpx.ConnectError("refused"),
        httpx.ConnectError("refused"),
    )

    with pytest.raises(SourceUnavailableError, match="ConnectError") as caught:
        harness.client.get(URL, max_bytes=100)

    assert isinstance(caught.value.__cause__, httpx.ConnectError)
    assert len(harness.server.requests) == 3


def test_errors_that_retrying_cannot_fix_raise_at_once(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.UnsupportedProtocol("simulated"))

    with pytest.raises(SourceUnavailableError) as caught:
        harness.client.get(URL, max_bytes=100)

    assert isinstance(caught.value.__cause__, httpx.UnsupportedProtocol)
    assert harness.sleeps == []


def test_redirect_loops_are_cut_off(tmp_path: Path) -> None:
    redirect = httpx.Response(302, headers={"Location": "https://feed.example.com/feed.txt"})
    harness = _harness(tmp_path, *[redirect] * (MAX_REDIRECT_COUNT + 1))

    with pytest.raises(SourceUnavailableError, match="redirected more than"):
        harness.client.get(URL, max_bytes=100)

    assert len(harness.server.requests) == MAX_REDIRECT_COUNT + 1
    assert harness.sleeps == []


FEED_CDN_POLICY = dataclasses.replace(
    TEST_POLICY, redirect_host_names_by_host={"feed.example.com": frozenset({"cdn.example.com"})}
)


def test_redirects_to_an_allowed_host_are_followed_and_the_requested_url_is_kept(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path,
        httpx.Response(301, headers={"Location": "https://cdn.example.com/feed.txt"}),
        httpx.Response(200, content=b"moved"),
        policy=FEED_CDN_POLICY,
    )

    response = harness.client.get(URL, max_bytes=100)

    assert (response.url, response.body) == (URL, b"moved")
    assert [str(request.url) for request in harness.server.requests] == [
        "https://feed.example.com/feed.txt",
        "https://cdn.example.com/feed.txt",
    ]


def test_a_redirect_host_is_followed_only_from_the_host_it_is_allowed_for(tmp_path: Path) -> None:
    rdap_url = Url.parse("https://rdap.example.com/domain/examplebank-login.test")
    harness = _harness(
        tmp_path,
        httpx.Response(302, headers={"Location": "https://cdn.example.com/answer.json"}),
        policy=FEED_CDN_POLICY,
    )

    with pytest.raises(SourceUnavailableError, match="redirected to a host we don't follow"):
        harness.client.get(rdap_url, max_bytes=100)

    assert len(harness.server.requests) == 1


def test_an_allowed_redirect_can_not_lead_on_to_another_host(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path,
        httpx.Response(302, headers={"Location": "https://cdn.example.com/feed.txt"}),
        httpx.Response(302, headers={"Location": "https://elsewhere.example.net/feed.txt"}),
        policy=FEED_CDN_POLICY,
    )

    with pytest.raises(SourceUnavailableError, match="redirected to a host we don't follow"):
        harness.client.get(URL, max_bytes=100)

    assert len(harness.server.requests) == 2


def test_relative_redirects_on_the_same_host_are_followed(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path,
        httpx.Response(302, headers={"Location": "/v2/feed.txt"}),
        httpx.Response(200, content=b"moved"),
    )

    assert harness.client.get(URL, max_bytes=100).body == b"moved"
    assert str(harness.server.requests[1].url) == "https://feed.example.com/v2/feed.txt"


@pytest.mark.parametrize(
    "location",
    [
        "https://elsewhere.example.net/feed.txt",
        "http://feed.example.com/feed.txt",
        "https://127.0.0.1:8080/anything",
    ],
)
def test_redirects_to_other_hosts_or_plain_http_are_refused(tmp_path: Path, location: str) -> None:
    harness = _harness(tmp_path, httpx.Response(302, headers={"Location": location}))

    with pytest.raises(SourceUnavailableError, match="redirected to"):
        harness.client.get(URL, max_bytes=100)

    assert len(harness.server.requests) == 1


def test_gzip_bodies_are_inflated(tmp_path: Path) -> None:
    body = b"line\n" * 1000
    harness = _harness(
        tmp_path, httpx.Response(200, content=gzip.compress(body), headers={"Content-Encoding": "gzip"})
    )

    assert harness.client.get(URL, max_bytes=len(body)).body == body
    assert harness.server.requests[0].headers["Accept-Encoding"] == "gzip"


def test_a_small_gzip_body_that_inflates_past_the_limit_is_refused(tmp_path: Path) -> None:
    bomb = gzip.compress(bytes(10_000_000))
    harness = _harness(tmp_path, httpx.Response(200, content=bomb, headers={"Content-Encoding": "gzip"}))

    with pytest.raises(SourceUnavailableError, match="1000000-byte limit"):
        harness.client.get(URL, max_bytes=1_000_000)


@pytest.mark.parametrize("encoding", ["gzip, gzip", "br", "deflate"])
def test_stacked_or_unrequested_encodings_are_refused(tmp_path: Path, encoding: str) -> None:
    harness = _harness(tmp_path, httpx.Response(200, content=b"x", headers={"Content-Encoding": encoding}))

    with pytest.raises(SourceUnavailableError, match="encoding we didn't ask for"):
        harness.client.get(URL, max_bytes=100)


def test_a_damaged_gzip_body_is_refused(tmp_path: Path) -> None:
    damaged = httpx.Response(
        200, headers={"Content-Encoding": "gzip"}, stream=httpx.ByteStream(b"not gzip at all")
    )
    harness = _harness(tmp_path, damaged)

    with pytest.raises(SourceUnavailableError, match="damaged gzip"):
        harness.client.get(URL, max_bytes=100)


def test_rate_limit_waits_for_retry_after_and_then_succeeds(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path, httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(200, content=b"ok")
    )

    assert harness.client.get(URL, max_bytes=100).body == b"ok"
    assert harness.sleeps == [7.0]


def test_rate_limit_with_a_date_waits_until_that_time(tmp_path: Path) -> None:
    clock_start = FakeClock().now()
    retry_at = email.utils.format_datetime(clock_start + timedelta(seconds=30), usegmt=True)
    harness = _harness(
        tmp_path, httpx.Response(429, headers={"Retry-After": retry_at}), httpx.Response(200, content=b"ok")
    )

    harness.client.get(URL, max_bytes=100)

    assert harness.sleeps == [30.0]


def test_rate_limit_longer_than_the_cap_raises_at_once(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(429, headers={"Retry-After": "3600"}))

    with pytest.raises(RateLimitedError, match="3600 s") as caught:
        harness.client.get(URL, max_bytes=100)

    assert harness.sleeps == []
    assert caught.value.retry_after_seconds == 3600.0


def test_rate_limit_after_the_last_attempt_carries_the_last_retry_after(tmp_path: Path) -> None:
    harness = _harness(tmp_path, *[httpx.Response(429, headers={"Retry-After": "5"})] * 3)

    with pytest.raises(RateLimitedError) as caught:
        harness.client.get(URL, max_bytes=100)

    assert harness.sleeps == [5.0, 5.0]
    assert caught.value.retry_after_seconds == 5.0


def test_rate_limit_without_retry_after_backs_off_and_then_raises(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(429), httpx.Response(429), httpx.Response(429))

    with pytest.raises(RateLimitedError) as caught:
        harness.client.get(URL, max_bytes=100)

    assert len(harness.sleeps) == 2
    assert all(0.5 <= wait_seconds <= 2.0 for wait_seconds in harness.sleeps)
    assert caught.value.retry_after_seconds is None


def test_unavailable_server_with_a_long_retry_after_is_not_waited_for(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(503, headers={"Retry-After": "86400"}))

    with pytest.raises(SourceUnavailableError) as caught:
        harness.client.get(URL, max_bytes=100)

    assert not isinstance(caught.value, RateLimitedError)
    assert harness.sleeps == []


@given(retry_after=st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126), max_size=40))
def test_any_retry_after_value_ends_in_a_rate_limited_error(retry_after: str) -> None:
    server = ScriptedServer(httpx.Response(429, headers={"Retry-After": retry_after}))
    client = HttpxClient(
        cache_folder=Path("unused-cache-folder"),
        clock=FakeClock(),
        policy=RequestPolicy(max_attempt_count=1),
        sleep=lambda _seconds: None,
        transport=httpx.MockTransport(server.handle),
    )

    with client, pytest.raises(RateLimitedError):
        client.get(URL, max_bytes=100)


def test_body_over_the_limit_is_rejected_while_streaming(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(200, content=iter([b"a" * 60, b"b" * 60])))

    with pytest.raises(SourceUnavailableError, match="100-byte limit"):
        harness.client.get(URL, max_bytes=100)

    assert len(harness.server.requests) == 1


def test_declared_length_over_the_limit_is_rejected_before_reading(tmp_path: Path) -> None:
    read_chunk_count = 0

    def chunks() -> Iterator[bytes]:
        nonlocal read_chunk_count
        read_chunk_count += 1
        yield b"x" * 10

    harness = _harness(tmp_path, httpx.Response(200, headers={"Content-Length": "5000"}, content=chunks()))

    with pytest.raises(SourceUnavailableError, match="5000 bytes"):
        harness.client.get(URL, max_bytes=100)

    assert read_chunk_count == 0


def test_download_that_takes_too_long_is_abandoned(tmp_path: Path) -> None:
    harness = _harness(tmp_path, policy=RequestPolicy(max_download_seconds=60.0))

    def slow_chunks() -> Iterator[bytes]:
        yield b"first"
        harness.clock.advance(61)
        yield b"second"

    harness.server.add(httpx.Response(200, content=slow_chunks()))

    with pytest.raises(SourceUnavailableError, match="longer than 60 s"):
        harness.client.get(URL, max_bytes=1000)


def test_max_bytes_must_be_positive(tmp_path: Path) -> None:
    harness = _harness(tmp_path)

    with pytest.raises(InvalidValueError):
        harness.client.get(URL, max_bytes=0)


def test_cached_body_is_returned_when_the_server_says_not_modified(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path,
        httpx.Response(200, content=b"feed v1", headers=VALIDATOR_HEADERS),
        httpx.Response(304),
    )

    first = harness.client.get(URL, max_bytes=100, use_cache=True)
    second = harness.client.get(URL, max_bytes=100, use_cache=True)

    assert first == HttpResponse(url=URL, status_code=200, body=b"feed v1", content_type="text/plain")
    assert second == HttpResponse(
        url=URL, status_code=304, body=b"feed v1", content_type="text/plain", is_not_modified=True
    )
    revalidation = harness.server.requests[1]
    assert revalidation.headers["If-None-Match"] == '"v1"'
    assert revalidation.headers["If-Modified-Since"] == "Wed, 09 Dec 2026 04:00:00 GMT"


def test_changed_body_replaces_the_cached_copy(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path,
        httpx.Response(200, content=b"feed v1", headers=VALIDATOR_HEADERS),
        httpx.Response(200, content=b"feed v2", headers={**VALIDATOR_HEADERS, "ETag": '"v2"'}),
        httpx.Response(304),
    )

    harness.client.get(URL, max_bytes=100, use_cache=True)
    harness.client.get(URL, max_bytes=100, use_cache=True)
    third = harness.client.get(URL, max_bytes=100, use_cache=True)

    assert third.body == b"feed v2"
    assert harness.server.requests[2].headers["If-None-Match"] == '"v2"'


def test_cache_is_neither_read_nor_written_unless_asked(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path,
        httpx.Response(200, content=b"feed v1", headers=VALIDATOR_HEADERS),
        httpx.Response(200, content=b"feed v1", headers=VALIDATOR_HEADERS),
        httpx.Response(200, content=b"feed v1", headers=VALIDATOR_HEADERS),
    )

    harness.client.get(URL, max_bytes=100)
    assert not harness.cache_folder.exists()
    harness.client.get(URL, max_bytes=100, use_cache=True)
    harness.client.get(URL, max_bytes=100)

    assert "If-None-Match" not in harness.server.requests[2].headers


def test_response_without_validators_drops_the_cached_copy(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path,
        httpx.Response(200, content=b"feed v1", headers=VALIDATOR_HEADERS),
        httpx.Response(200, content=b"feed v2"),
        httpx.Response(200, content=b"feed v3"),
    )

    harness.client.get(URL, max_bytes=100, use_cache=True)
    harness.client.get(URL, max_bytes=100, use_cache=True)
    harness.client.get(URL, max_bytes=100, use_cache=True)

    assert not _cache_file(harness).exists()
    assert "If-None-Match" not in harness.server.requests[2].headers


def test_damaged_cache_file_is_ignored(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(200, content=b"fresh"))
    harness.cache_folder.mkdir()
    _cache_file(harness).write_bytes(b"\x00garbage")

    response = harness.client.get(URL, max_bytes=100, use_cache=True)

    assert response.body == b"fresh"
    assert "If-None-Match" not in harness.server.requests[0].headers


def test_unwritable_cache_does_not_fail_the_request(tmp_path: Path) -> None:
    server = ScriptedServer(httpx.Response(200, content=b"feed", headers=VALIDATOR_HEADERS))
    in_the_way = tmp_path / "file"
    in_the_way.write_text("not a folder", encoding="utf-8")
    client = HttpxClient(
        cache_folder=in_the_way, clock=FakeClock(), transport=httpx.MockTransport(server.handle)
    )

    assert client.get(URL, max_bytes=100, use_cache=True).body == b"feed"


def test_validator_with_unsafe_characters_is_not_stored(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(200, content=b"feed", headers=[(b"ETag", b'"\xe9t\xe9"')]))

    harness.client.get(URL, max_bytes=100, use_cache=True)

    assert not _cache_file(harness).exists()


def test_cached_copy_over_the_limit_is_not_returned(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path, httpx.Response(200, content=b"x" * 50, headers=VALIDATOR_HEADERS), httpx.Response(304)
    )
    harness.client.get(URL, max_bytes=100, use_cache=True)

    with pytest.raises(SourceUnavailableError, match="cached copy"):
        harness.client.get(URL, max_bytes=10, use_cache=True)


def test_not_modified_without_a_cached_copy_returns_an_empty_body(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(304))

    response = harness.client.get(URL, max_bytes=100, headers={"If-None-Match": '"mine"'})

    assert (response.status_code, response.body, response.is_not_modified) == (304, b"", True)


def test_closed_client_refuses_new_requests(tmp_path: Path) -> None:
    harness = _harness(tmp_path, httpx.Response(200, content=b"ok"))

    with harness.client as client:
        assert client.get(URL, max_bytes=100).body == b"ok"

    with pytest.raises(RuntimeError):
        harness.client.get(URL, max_bytes=100)
