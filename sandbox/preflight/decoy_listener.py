import contextlib
import selectors
import socket
import threading
from typing import Final

LOOPBACK_IPV4: Final = "127.0.0.1"
LOOPBACK_IPV6: Final = "::1"
POLL_SECONDS: Final = 0.2
MAX_DATAGRAM_BYTES: Final = 2048


class DecoyListener:
    """TCP and UDP listeners on one loopback port that count every connection and every datagram."""

    def __init__(self, *, port: int = 0) -> None:
        self._requested_port = port
        self._sockets: list[socket.socket] = []
        self._lock = threading.Lock()
        self._connection_count = 0
        self._datagram_count = 0
        self._is_stopping = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> int:
        tcp_listener = socket.create_server((LOOPBACK_IPV4, self._requested_port))
        port: int = tcp_listener.getsockname()[1]
        self._sockets.append(tcp_listener)
        self._add_if_possible(socket.AF_INET, socket.SOCK_DGRAM, LOOPBACK_IPV4, port)
        self._add_if_possible(socket.AF_INET6, socket.SOCK_STREAM, LOOPBACK_IPV6, port)
        self._add_if_possible(socket.AF_INET6, socket.SOCK_DGRAM, LOOPBACK_IPV6, port)
        self._thread = threading.Thread(target=self._listen, name="decoy-listener", daemon=True)
        self._thread.start()
        return port

    def stop(self) -> None:
        self._is_stopping.set()
        if self._thread is not None:
            self._thread.join(timeout=2 * POLL_SECONDS + 1)
        for listener in self._sockets:
            listener.close()

    @property
    def connection_count(self) -> int:
        with self._lock:
            return self._connection_count

    @property
    def datagram_count(self) -> int:
        with self._lock:
            return self._datagram_count

    def _add_if_possible(
        self, family: socket.AddressFamily, kind: socket.SocketKind, host: str, port: int
    ) -> None:
        listener = socket.socket(family, kind)
        try:
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.bind((host, port))
            if kind == socket.SOCK_STREAM:
                listener.listen()
        except OSError:
            listener.close()
            return
        self._sockets.append(listener)

    def _listen(self) -> None:
        with selectors.DefaultSelector() as selector:
            for listener in self._sockets:
                selector.register(listener, selectors.EVENT_READ)
            while not self._is_stopping.is_set():
                for key, _ in selector.select(timeout=POLL_SECONDS):
                    ready = key.fileobj
                    if isinstance(ready, socket.socket):
                        self._take_contact(ready)

    def _take_contact(self, listener: socket.socket) -> None:
        is_connection = listener.type == socket.SOCK_STREAM
        with contextlib.suppress(OSError):
            if is_connection:
                connection, _ = listener.accept()
                connection.close()
            else:
                listener.recvfrom(MAX_DATAGRAM_BYTES)
        with self._lock:
            if is_connection:
                self._connection_count += 1
            else:
                self._datagram_count += 1
