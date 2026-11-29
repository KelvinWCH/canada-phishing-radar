import os
from pathlib import Path
from typing import Final, override

from phishing_radar.vpn.interfaces.tunnel_control import TunnelControl
from phishing_radar.vpn.models.vpn_exit import TunnelState

REQUEST_FILE_NAME: Final = "request"
STATE_FILE_NAME: Final = "state"
_MAX_STATE_BYTES: Final = 16


class FolderTunnelControl(TunnelControl):
    """Writes the wanted state to ``request`` and reads the sidecar's answer from ``state``."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder

    @override
    def request_state(self, state: TunnelState) -> None:
        temporary_path = self._folder / f".{REQUEST_FILE_NAME}.{os.getpid()}.tmp"
        temporary_path.write_text(f"{state.value}\n", encoding="ascii")
        temporary_path.replace(self._folder / REQUEST_FILE_NAME)

    @override
    def find_state(self) -> TunnelState | None:
        try:
            with (self._folder / STATE_FILE_NAME).open("rb") as file:
                text = file.read(_MAX_STATE_BYTES).decode("ascii", "replace").strip()
        except OSError:
            return None
        try:
            return TunnelState(text)
        except ValueError:
            return None
