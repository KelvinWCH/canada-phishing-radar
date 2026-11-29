from dataclasses import dataclass
from datetime import datetime
from typing import Final

from phishing_radar.vpn.interfaces.tunnel_meter import TunnelMeter

BITS_PER_BYTE: Final = 8
BITS_PER_MEGABIT: Final = 1_000_000


@dataclass(frozen=True, slots=True, kw_only=True)
class _TunnelReading:
    received_bytes: int
    read_at: datetime


class TunnelRateMeter:
    """Measures the tunnel's average download rate between one call and the next."""

    def __init__(self, tunnel: TunnelMeter) -> None:
        self._tunnel = tunnel
        self._last_reading: _TunnelReading | None = None

    def measure_mbps(self, now: datetime) -> float | None:
        received_bytes = self._tunnel.read_received_bytes()
        last_reading = self._last_reading
        self._last_reading = (
            None if received_bytes is None else _TunnelReading(received_bytes=received_bytes, read_at=now)
        )
        if received_bytes is None or last_reading is None:
            return None
        elapsed_seconds = (now - last_reading.read_at).total_seconds()
        byte_count = received_bytes - last_reading.received_bytes
        if elapsed_seconds <= 0 or byte_count < 0:
            return None
        return byte_count * BITS_PER_BYTE / elapsed_seconds / BITS_PER_MEGABIT
