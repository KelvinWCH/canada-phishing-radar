import json
import socket
import threading
import time
from collections.abc import Callable

import pytest

from phishing_radar.certificates.certstream_client import DEFAULT_MAX_MESSAGE_BYTES, CertstreamClient
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from tests.examples.recorded_fixtures import read_fixture
from tests.fakes.fake_clock import FakeClock
from tests.unit.certificates.replay_server import ReplayServer

RECORDED_MESSAGES = read_fixture("certstream_lite_messages.jsonl").decode().splitlines()
FIRST_CERTIFICATE_MESSAGE = RECORDED_MESSAGES[0]
HEARTBEAT_MESSAGE = RECORDED_MESSAGES[1]
LAST_CERTIFICATE_MESSAGE = RECORDED_MESSAGES[6]
RECORDED_DOMAIN_NAMES = [
    ["examplebank-secure.test", "login.examplebank-secure.test"],
    ["mail.northwind-payments.test"],
    ["secure-maple-trust.test"],
]
QUICK_RECONNECT_SECONDS = 0.05
LONG_WAIT_SECONDS = 10.0


def _client(stream_url: str, *, max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES) -> CertstreamClient:
    return CertstreamClient(
        clock=FakeClock(),
        stream_url=stream_url,
        max_message_bytes=max_message_bytes,
        first_reconnect_delay_seconds=QUICK_RECONNECT_SECONDS,
        max_reconnect_delay_seconds=QUICK_RECONNECT_SECONDS * 2,
    )


def _unreachable_url() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port: int = listener.getsockname()[1]
    return f"ws://127.0.0.1:{port}/"


def _domain_name_lists(batch: list[Certificate]) -> list[list[str]]:
    return [sorted(str(domain_name) for domain_name in certificate.domain_names) for certificate in batch]


def _close_when(client: CertstreamClient, is_ready: Callable[[], bool]) -> threading.Thread:
    def close_when_ready() -> None:
        deadline = time.monotonic() + LONG_WAIT_SECONDS
        while not is_ready() and time.monotonic() < deadline:
            time.sleep(0.01)
        client.close()

    thread = threading.Thread(target=close_when_ready, daemon=True)
    thread.start()
    return thread


def test_reads_the_recorded_messages_and_counts_them() -> None:
    with ReplayServer([RECORDED_MESSAGES]) as server, _client(server.url) as client:
        batch = next(client.read_batches(max_batch_size=3, max_wait_seconds=LONG_WAIT_SECONDS))

        assert _domain_name_lists(batch) == RECORDED_DOMAIN_NAMES
        assert client.certificate_count == 3
        assert client.skipped_message_count == 3
        assert client.received_byte_count == sum(len(message.encode()) for message in RECORDED_MESSAGES)
        assert client.reconnect_count == 0
        assert client.is_connected
        assert server.user_agents == ["PhishingRadar/0.1"]

    assert not client.is_connected


def test_batches_are_cut_at_the_size_limit() -> None:
    session = [*RECORDED_MESSAGES, FIRST_CERTIFICATE_MESSAGE]
    with ReplayServer([session]) as server, _client(server.url) as client:
        batches = client.read_batches(max_batch_size=2, max_wait_seconds=LONG_WAIT_SECONDS)

        assert [len(next(batches)), len(next(batches))] == [2, 2]


def test_yields_an_empty_batch_when_nothing_arrives_in_time() -> None:
    with ReplayServer([[HEARTBEAT_MESSAGE]]) as server, _client(server.url) as client:
        started_at = time.monotonic()
        batch = next(client.read_batches(max_batch_size=10, max_wait_seconds=0.3))
        elapsed_seconds = time.monotonic() - started_at

        assert batch == []
        assert 0.25 <= elapsed_seconds < LONG_WAIT_SECONDS / 2
        assert client.skipped_message_count == 0


def test_reconnects_after_the_server_drops_the_connection() -> None:
    sessions = [[FIRST_CERTIFICATE_MESSAGE], [LAST_CERTIFICATE_MESSAGE]]
    with ReplayServer(sessions) as server, _client(server.url) as client:
        batch = next(client.read_batches(max_batch_size=2, max_wait_seconds=LONG_WAIT_SECONDS))

        assert _domain_name_lists(batch) == [RECORDED_DOMAIN_NAMES[0], RECORDED_DOMAIN_NAMES[2]]
        assert client.reconnect_count == 1
        assert server.connection_count == 2


def test_skips_an_oversized_message_and_reopens_the_stream() -> None:
    oversized_heartbeat = json.dumps({"message_type": "heartbeat", "padding": "x" * 5000})
    sessions = [[oversized_heartbeat], [LAST_CERTIFICATE_MESSAGE]]
    with ReplayServer(sessions) as server, _client(server.url, max_message_bytes=4096) as client:
        batch = next(client.read_batches(max_batch_size=1, max_wait_seconds=LONG_WAIT_SECONDS))

        assert _domain_name_lists(batch) == [RECORDED_DOMAIN_NAMES[2]]
        assert client.skipped_message_count == 1
        assert client.reconnect_count == 1


def test_yields_empty_batches_on_time_while_the_server_is_unreachable() -> None:
    client = _client(_unreachable_url())
    batches = client.read_batches(max_batch_size=10, max_wait_seconds=0.2)

    started_at = time.monotonic()
    assert [next(batches) for _ in range(3)] == [[], [], []]
    assert time.monotonic() - started_at < LONG_WAIT_SECONDS / 2
    assert not client.is_connected
    assert client.reconnect_count == 0

    client.close()
    assert list(batches) == []


def test_close_from_another_thread_ends_the_iteration() -> None:
    with ReplayServer([[HEARTBEAT_MESSAGE]]) as server, _client(server.url) as client:
        closer = _close_when(client, lambda: client.is_connected)
        started_at = time.monotonic()
        batches = list(client.read_batches(max_batch_size=10, max_wait_seconds=LONG_WAIT_SECONDS))
        elapsed_seconds = time.monotonic() - started_at
        closer.join(timeout=LONG_WAIT_SECONDS)

        assert batches == []
        assert elapsed_seconds < LONG_WAIT_SECONDS / 2
        assert not client.is_connected


def test_close_still_yields_the_certificates_already_read() -> None:
    with ReplayServer([[FIRST_CERTIFICATE_MESSAGE]]) as server, _client(server.url) as client:
        closer = _close_when(client, lambda: client.certificate_count == 1)
        batches = list(client.read_batches(max_batch_size=10, max_wait_seconds=LONG_WAIT_SECONDS))
        closer.join(timeout=LONG_WAIT_SECONDS)

        assert [_domain_name_lists(batch) for batch in batches] == [[RECORDED_DOMAIN_NAMES[0]]]


def test_closing_before_reading_yields_nothing() -> None:
    client = _client(_unreachable_url())
    client.close()

    assert list(client.read_batches(max_batch_size=10, max_wait_seconds=LONG_WAIT_SECONDS)) == []


@pytest.mark.parametrize(
    "stream_url", ["http://localhost:8080/", "ws:///no-host", "ws://[::1/", "localhost:8080", ""]
)
def test_rejects_stream_urls_that_are_not_websocket_urls(stream_url: str) -> None:
    with pytest.raises(ConfigurationError):
        CertstreamClient(clock=FakeClock(), stream_url=stream_url)


@pytest.mark.parametrize(
    ("max_message_bytes", "first_delay_seconds", "max_delay_seconds"),
    [(0, 1.0, 60.0), (1024, 0.0, 60.0), (1024, 10.0, 5.0), (1024, float("nan"), 60.0)],
)
def test_rejects_invalid_settings(
    max_message_bytes: int, first_delay_seconds: float, max_delay_seconds: float
) -> None:
    with pytest.raises(ConfigurationError):
        CertstreamClient(
            clock=FakeClock(),
            max_message_bytes=max_message_bytes,
            first_reconnect_delay_seconds=first_delay_seconds,
            max_reconnect_delay_seconds=max_delay_seconds,
        )


@pytest.mark.parametrize(
    ("max_batch_size", "max_wait_seconds"), [(0, 1.0), (10, 0.0), (10, -1.0), (10, float("nan"))]
)
def test_read_batches_rejects_limits_that_are_not_positive(
    max_batch_size: int, max_wait_seconds: float
) -> None:
    client = _client(_unreachable_url())

    with pytest.raises(InvalidValueError):
        client.read_batches(max_batch_size=max_batch_size, max_wait_seconds=max_wait_seconds)
