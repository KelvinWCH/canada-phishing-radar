import logging
import threading
import time
from collections.abc import Iterator
from types import TracebackType
from typing import Final, Self, override
from urllib.parse import urlsplit

from websockets.exceptions import ConnectionClosed, WebSocketException
from websockets.frames import CloseCode
from websockets.sync.client import ClientConnection, connect

from phishing_radar.certificates.certstream_message_parser import CertstreamMessageParser
from phishing_radar.certificates.interfaces.certificate_stream import CertificateStream
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError

DEFAULT_CERTSTREAM_URL: Final = "ws://localhost:8080/"
DEFAULT_MAX_MESSAGE_BYTES: Final = 1024 * 1024
DEFAULT_FIRST_RECONNECT_DELAY_SECONDS: Final = 1.0
DEFAULT_MAX_RECONNECT_DELAY_SECONDS: Final = 60.0
_OPEN_TIMEOUT_SECONDS: Final = 10.0
_PING_INTERVAL_SECONDS: Final = 20.0
_PING_TIMEOUT_SECONDS: Final = 20.0
_CLOSE_TIMEOUT_SECONDS: Final = 5.0
_USER_AGENT: Final = "PhishingRadar/0.1"
_WEBSOCKET_SCHEMES: Final = frozenset({"ws", "wss"})
_LOGGER: Final = logging.getLogger(__name__)


class CertstreamClient(CertificateStream):
    """Reads certificates in batches from certstream-server-go, reconnecting with capped exponential backoff.

    Malformed or unusable messages are counted in ``skipped_message_count`` and skipped, and so is a message
    over ``max_message_bytes`` (the connection is dropped and reopened). Heartbeats are ignored. While the
    server is unreachable, ``read_batches`` keeps yielding empty batches on time. Read from one thread;
    ``close()`` and the counters may be used from any thread. Opening a connection may take up to 10
    seconds, so a batch can be late while the server is hanging.
    """

    def __init__(
        self,
        *,
        clock: Clock,
        stream_url: str = DEFAULT_CERTSTREAM_URL,
        max_message_bytes: int = DEFAULT_MAX_MESSAGE_BYTES,
        first_reconnect_delay_seconds: float = DEFAULT_FIRST_RECONNECT_DELAY_SECONDS,
        max_reconnect_delay_seconds: float = DEFAULT_MAX_RECONNECT_DELAY_SECONDS,
    ) -> None:
        _check_stream_url(stream_url)
        if max_message_bytes < 1:
            raise ConfigurationError(f"max_message_bytes must be positive, got {max_message_bytes}")
        if not 0 < first_reconnect_delay_seconds <= max_reconnect_delay_seconds:
            raise ConfigurationError(
                "reconnect delays must be positive, the first no longer than the maximum"
            )
        self._parser = CertstreamMessageParser(clock)
        self._stream_url = stream_url
        self._max_message_bytes = max_message_bytes
        self._first_reconnect_delay_seconds = first_reconnect_delay_seconds
        self._max_reconnect_delay_seconds = max_reconnect_delay_seconds
        self._reconnect_delay_seconds = first_reconnect_delay_seconds
        self._next_connect_at = 0.0
        self._closed = threading.Event()
        self._lock = threading.Lock()
        self._connection: ClientConnection | None = None
        self._has_connected = False
        self._certificate_count = 0
        self._skipped_message_count = 0
        self._received_byte_count = 0
        self._reconnect_count = 0

    @property
    def certificate_count(self) -> int:
        return self._certificate_count

    @property
    def skipped_message_count(self) -> int:
        return self._skipped_message_count

    @property
    def received_byte_count(self) -> int:
        return self._received_byte_count

    @property
    def reconnect_count(self) -> int:
        return self._reconnect_count

    @property
    def is_connected(self) -> bool:
        return self._connection is not None

    @override
    def read_batches(self, *, max_batch_size: int, max_wait_seconds: float) -> Iterator[list[Certificate]]:
        if max_batch_size < 1 or not max_wait_seconds > 0:
            raise InvalidValueError("max_batch_size and max_wait_seconds must be positive")
        return self._batches(max_batch_size, max_wait_seconds)

    @override
    def close(self) -> None:
        self._closed.set()
        with self._lock:
            connection, self._connection = self._connection, None
        if connection is not None:
            connection.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def _batches(self, max_batch_size: int, max_wait_seconds: float) -> Iterator[list[Certificate]]:
        while True:
            batch = self._read_batch(max_batch_size, max_wait_seconds)
            if self._closed.is_set():
                if batch:
                    yield batch
                return
            yield batch

    def _read_batch(self, max_batch_size: int, max_wait_seconds: float) -> list[Certificate]:
        deadline = time.monotonic() + max_wait_seconds
        batch: list[Certificate] = []
        while len(batch) < max_batch_size and not self._closed.is_set():
            remaining_seconds = deadline - time.monotonic()
            if remaining_seconds <= 0:
                break
            connection = self._connection
            if connection is None:
                connection = self._connect(remaining_seconds)
                if connection is None:
                    continue
            certificate = self._receive_certificate(connection, remaining_seconds)
            if certificate is not None:
                batch.append(certificate)
        return batch

    def _connect(self, remaining_seconds: float) -> ClientConnection | None:
        wait_seconds = self._next_connect_at - time.monotonic()
        if wait_seconds > 0:
            self._closed.wait(min(wait_seconds, remaining_seconds))
            return None
        try:
            connection = connect(
                self._stream_url,
                compression=None,
                proxy=None,
                user_agent_header=_USER_AGENT,
                open_timeout=_OPEN_TIMEOUT_SECONDS,
                ping_interval=_PING_INTERVAL_SECONDS,
                ping_timeout=_PING_TIMEOUT_SECONDS,
                close_timeout=_CLOSE_TIMEOUT_SECONDS,
                max_size=self._max_message_bytes,
                legacy=True,
            )
        except (OSError, WebSocketException) as error:
            self._schedule_reconnect(f"can't connect ({type(error).__name__})")
            return None
        with self._lock:
            is_closed = self._closed.is_set()
            if not is_closed:
                self._connection = connection
        if is_closed:
            connection.close()
            return None
        if self._has_connected:
            self._reconnect_count += 1
            _LOGGER.info("Reconnected to the certificate stream")
        self._has_connected = True
        self._reconnect_delay_seconds = self._first_reconnect_delay_seconds
        return connection

    def _receive_certificate(
        self, connection: ClientConnection, timeout_seconds: float
    ) -> Certificate | None:
        try:
            raw_message = connection.recv(timeout=timeout_seconds, decode=False)
        except TimeoutError:
            return None
        except ConnectionClosed as error:
            self._forget_connection(connection, error)
            return None
        self._received_byte_count += len(raw_message)
        try:
            certificate = self._parser.parse(raw_message)
        except InvalidValueError:
            self._skipped_message_count += 1
            return None
        if certificate is not None:
            self._certificate_count += 1
        return certificate

    def _forget_connection(self, connection: ClientConnection, error: ConnectionClosed) -> None:
        with self._lock:
            if self._connection is connection:
                self._connection = None
        if error.sent is not None and error.sent.code == CloseCode.MESSAGE_TOO_BIG:
            self._skipped_message_count += 1
        if not self._closed.is_set():
            self._schedule_reconnect(f"connection lost ({error})")

    def _schedule_reconnect(self, reason: str) -> None:
        delay_seconds = self._reconnect_delay_seconds
        self._next_connect_at = time.monotonic() + delay_seconds
        self._reconnect_delay_seconds = min(delay_seconds * 2, self._max_reconnect_delay_seconds)
        _LOGGER.warning("Certificate stream %s; reconnecting in %.1f s", reason, delay_seconds)


def _check_stream_url(stream_url: str) -> None:
    message = f"certificate stream URL must be ws:// or wss:// with a host: {stream_url!r}"
    try:
        parts = urlsplit(stream_url)
        host = parts.hostname
    except ValueError as error:
        raise ConfigurationError(message) from error
    if parts.scheme not in _WEBSOCKET_SCHEMES or not host:
        raise ConfigurationError(message)
