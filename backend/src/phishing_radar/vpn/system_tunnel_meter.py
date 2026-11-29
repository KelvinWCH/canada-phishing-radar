import re
from pathlib import Path
from typing import Final, override

from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.vpn.interfaces.tunnel_meter import TunnelMeter

_INTERFACE_NAME_PATTERN: Final = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,14}")


class SystemTunnelMeter(TunnelMeter):
    """Reads ``<interfaces folder>/<tunnel>/statistics/rx_bytes``."""

    def __init__(self, *, interfaces_folder: Path, tunnel_interface_name: str) -> None:
        if not _INTERFACE_NAME_PATTERN.fullmatch(tunnel_interface_name):
            raise ConfigurationError(f"not a network interface name: {tunnel_interface_name!r}")
        self._counter_path = interfaces_folder / tunnel_interface_name / "statistics" / "rx_bytes"

    @override
    def read_received_bytes(self) -> int | None:
        try:
            text = self._counter_path.read_text(encoding="ascii")
        except (OSError, UnicodeDecodeError):
            return None
        stripped = text.strip()
        if not stripped.isdigit():
            return None
        return int(stripped)
