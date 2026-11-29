from abc import ABC, abstractmethod

from phishing_radar.device.models.device_memory import DeviceMemory


class MemoryMeter(ABC):
    """Reads how much memory the machine has and how much is available."""

    @abstractmethod
    def measure(self) -> DeviceMemory | None: ...
