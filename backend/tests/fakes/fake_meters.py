from collections.abc import Sequence
from typing import override

from phishing_radar.storage.interfaces.storage_meter import StorageMeter
from phishing_radar.vpn.interfaces.tunnel_meter import TunnelMeter


class FakeTunnelMeter(TunnelMeter):
    """Returns the given readings in order, then keeps returning the last one."""

    def __init__(self, readings: Sequence[int | None]) -> None:
        self._readings = list(readings)

    @override
    def read_received_bytes(self) -> int | None:
        if len(self._readings) > 1:
            return self._readings.pop(0)
        return self._readings[0] if self._readings else None


class FakeStorageMeter(StorageMeter):
    """Reports fixed sizes."""

    def __init__(self, *, data_bytes: int, free_bytes: int) -> None:
        self._data_bytes = data_bytes
        self._free_bytes = free_bytes

    @override
    def measure_data_bytes(self) -> int:
        return self._data_bytes

    @override
    def measure_free_bytes(self) -> int:
        return self._free_bytes
