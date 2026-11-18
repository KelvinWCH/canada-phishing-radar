from typing import override

from phishing_radar.vpn.interfaces.tunnel_control import TunnelControl
from phishing_radar.vpn.models.vpn_exit import TunnelState


class FakeTunnelControl(TunnelControl):
    """Keeps the tunnel state in memory and records every request."""

    def __init__(self, state: TunnelState | None = TunnelState.UP) -> None:
        self.state = state
        self.requests: list[TunnelState] = []
        self.ignores_down_requests = False
        self.ignores_up_requests = False

    @override
    def request_state(self, state: TunnelState) -> None:
        self.requests.append(state)
        if state is TunnelState.DOWN and self.ignores_down_requests:
            return
        if state is TunnelState.UP and self.ignores_up_requests:
            return
        self.state = state

    @override
    def find_state(self) -> TunnelState | None:
        return self.state
