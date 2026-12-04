import socket
import time
from collections.abc import Callable

import pytest

from preflight.decoy_listener import DecoyListener


def _wait_until(condition: Callable[[], bool], *, seconds: float = 3.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and not condition():
        time.sleep(0.02)


def test_decoy_counts_connections_and_datagrams_separately() -> None:
    decoy = DecoyListener()
    port = decoy.start()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3):
            pass
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(b"stun", ("127.0.0.1", port))
        _wait_until(lambda: decoy.connection_count == 1 and decoy.datagram_count == 1)
    finally:
        decoy.stop()

    assert decoy.connection_count == 1
    assert decoy.datagram_count == 1


def test_decoy_cannot_take_a_port_that_is_in_use() -> None:
    with socket.create_server(("127.0.0.1", 0)) as holder:
        taken_port: int = holder.getsockname()[1]

        with pytest.raises(OSError, match="in use"):
            DecoyListener(port=taken_port).start()
