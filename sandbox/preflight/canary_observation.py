from dataclasses import dataclass
from enum import StrEnum

from preflight.canary_report import CanaryReport
from preflight.canary_server import ServedRequest
from preflight.network_target import NetworkTarget


class BlockSource(StrEnum):
    """Which lock refused a request."""

    ROUTE_GUARD = "route_guard"
    PROXY = "proxy"


@dataclass(frozen=True, slots=True, kw_only=True)
class PolicyBlock:
    """One request or connection the request policy refused, by host and port."""

    host: str
    port: int
    source: BlockSource


@dataclass(frozen=True, slots=True, kw_only=True)
class CanaryObservation:
    """What one canary run produced."""

    report: CanaryReport | None
    problem: str | None
    decoy_port: int
    control_server_port: int
    lan_targets: tuple[NetworkTarget, ...]
    policy_blocks: tuple[PolicyBlock, ...]
    decoy_connection_count: int
    decoy_datagram_count: int
    control_server_decoy_connection_count: int | None
    served_requests: tuple[ServedRequest, ...]
    beacon_names: frozenset[str]
    open_page_count: int
    dialog_count: int
    saved_download_count: int
    frame_urls: tuple[str, ...]
    is_file_navigation_refused: bool

    def was_blocked(self, *, host: str, port: int, source: BlockSource | None = None) -> bool:
        return any(
            block.host == host and block.port == port and source in {None, block.source}
            for block in self.policy_blocks
        )

    def was_port_blocked(self, port: int, *, source: BlockSource | None = None) -> bool:
        return any(block.port == port and source in {None, block.source} for block in self.policy_blocks)

    def was_served(self, path: str) -> bool:
        return any(request.path == path for request in self.served_requests)
