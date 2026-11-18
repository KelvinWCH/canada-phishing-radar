from typing import override

from phishing_radar.device.interfaces.memory_meter import MemoryMeter
from phishing_radar.device.models.device_memory import DeviceMemory


class FakeMemoryMeter(MemoryMeter):
    """Reports fixed memory, or none."""

    def __init__(self, memory: DeviceMemory | None) -> None:
        self._memory = memory

    @override
    def measure(self) -> DeviceMemory | None:
        return self._memory
