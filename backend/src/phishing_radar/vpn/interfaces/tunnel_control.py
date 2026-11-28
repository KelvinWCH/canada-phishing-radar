from abc import ABC, abstractmethod

from phishing_radar.vpn.models.vpn_exit import TunnelState


class TunnelControl(ABC):
    """Requests a tunnel state from the VPN sidecar and reads the state it reports."""

    @abstractmethod
    def request_state(self, state: TunnelState) -> None: ...

    @abstractmethod
    def find_state(self) -> TunnelState | None: ...
