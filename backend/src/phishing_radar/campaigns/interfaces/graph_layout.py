from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass

from phishing_radar.campaigns.models.campaign import Campaign


@dataclass(frozen=True, slots=True, kw_only=True)
class NodePosition:
    """Where one graph node goes, with coordinates roughly from -1 to 1."""

    node_id: str
    x: float
    y: float


class GraphLayout(ABC):
    """A deterministic (seeded) layout of campaigns as candidate and signal nodes."""

    @abstractmethod
    def position_nodes(self, campaigns: Sequence[Campaign]) -> list[NodePosition]: ...
