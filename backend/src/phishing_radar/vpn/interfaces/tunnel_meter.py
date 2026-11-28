from abc import ABC, abstractmethod


class TunnelMeter(ABC):
    """Counts the bytes the VPN tunnel has received."""

    @abstractmethod
    def read_received_bytes(self) -> int | None: ...
