import hashlib
import logging
import math
from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, Self, override

import numpy as np
import numpy.typing as npt

from phishing_radar.campaigns.interfaces.graph_layout import GraphLayout, NodePosition
from phishing_radar.campaigns.models.campaign import Campaign
from phishing_radar.common.models.errors import ConfigurationError

DEFAULT_SEED: Final = 7
DEFAULT_MAX_NODE_COUNT: Final = 3000
DEFAULT_ITERATION_COUNT: Final = 50
CELL_PADDING_RATIO: Final = 0.12
COORDINATE_DECIMALS: Final = 5
_INITIAL_TEMPERATURE: Final = 0.1
_GRAVITY_RATIO: Final = 0.3
_SOFTENING_RATIO: Final = 0.04
_MIN_EXTENT: Final = 1e-12
_MAX_PAIRS_PER_CHUNK: Final = 1_000_000
_SEED_HEX_DIGITS: Final = 16

type Points = npt.NDArray[np.float64]
type Indexes = npt.NDArray[np.intp]

_LOGGER: Final = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True, kw_only=True)
class _CampaignGraph:
    """One campaign as a graph: node ids (candidates, then signals) and its links as pairs of node indexes."""

    campaign_id: str
    node_ids: tuple[str, ...]
    link_sources: tuple[int, ...]
    link_targets: tuple[int, ...]

    @classmethod
    def from_campaign(cls, campaign: Campaign) -> Self:
        candidate_ids = sorted(campaign.candidate_ids)
        signals = sorted(campaign.shared_signals, key=lambda signal: (signal.node_id, signal.value))
        index_by_candidate_id = {candidate_id: index for index, candidate_id in enumerate(candidate_ids)}
        link_sources: list[int] = []
        link_targets: list[int] = []
        for offset, signal in enumerate(signals):
            for candidate_id in sorted(signal.candidate_ids):
                link_sources.append(len(candidate_ids) + offset)
                link_targets.append(index_by_candidate_id[candidate_id])
        return cls(
            campaign_id=campaign.campaign_id,
            node_ids=(*candidate_ids, *(signal.node_id for signal in signals)),
            link_sources=tuple(link_sources),
            link_targets=tuple(link_targets),
        )

    @property
    def node_count(self) -> int:
        return len(self.node_ids)


@dataclass(frozen=True, slots=True, kw_only=True)
class _Cell:
    """A square area of the final [-1, 1] canvas that holds one campaign."""

    center_x: float
    center_y: float
    half_size: float


class ForceGraphLayout(GraphLayout):
    """A deterministic force-directed layout of candidate and signal nodes, one grid cell per campaign."""

    def __init__(
        self,
        *,
        seed: int = DEFAULT_SEED,
        max_node_count: int = DEFAULT_MAX_NODE_COUNT,
        iteration_count: int = DEFAULT_ITERATION_COUNT,
    ) -> None:
        if max_node_count < 1 or iteration_count < 1:
            raise ConfigurationError("a graph layout needs room for nodes and at least one iteration")
        self._seed = seed
        self._max_node_count = max_node_count
        self._iteration_count = iteration_count

    @override
    def position_nodes(self, campaigns: Sequence[Campaign]) -> list[NodePosition]:
        graphs = self._graphs_within_cap(campaigns)
        local_points = self._lay_out(graphs)
        cells = _pack_cells([graph.node_count for graph in graphs])
        positions: list[NodePosition] = []
        placed_node_ids: set[str] = set()
        for graph, points, cell in zip(graphs, local_points, cells, strict=True):
            scale = cell.half_size * (1.0 - CELL_PADDING_RATIO)
            for node_id, (x, y) in zip(graph.node_ids, points.tolist(), strict=True):
                if node_id in placed_node_ids:
                    continue
                placed_node_ids.add(node_id)
                positions.append(
                    NodePosition(
                        node_id=node_id,
                        x=round(cell.center_x + x * scale, COORDINATE_DECIMALS),
                        y=round(cell.center_y + y * scale, COORDINATE_DECIMALS),
                    )
                )
        return positions

    def _graphs_within_cap(self, campaigns: Sequence[Campaign]) -> list[_CampaignGraph]:
        graphs = sorted(
            (_CampaignGraph.from_campaign(campaign) for campaign in campaigns),
            key=lambda graph: (-graph.node_count, graph.campaign_id),
        )
        kept: list[_CampaignGraph] = []
        node_total = 0
        for graph in graphs:
            if node_total + graph.node_count <= self._max_node_count:
                kept.append(graph)
                node_total += graph.node_count
        if len(kept) < len(graphs):
            _LOGGER.info("graph layout left out %d campaigns over the node cap", len(graphs) - len(kept))
        return kept

    def _lay_out(self, graphs: list[_CampaignGraph]) -> list[Points]:
        indexes_by_node_count: defaultdict[int, list[int]] = defaultdict(list)
        for index, graph in enumerate(graphs):
            indexes_by_node_count[graph.node_count].append(index)
        points_by_index: dict[int, Points] = {}
        for node_count, indexes in indexes_by_node_count.items():
            batch = self._simulate([graphs[index] for index in indexes], node_count)
            for index, points in zip(indexes, batch, strict=True):
                points_by_index[index] = _fit_to_unit_square(points)
        return [points_by_index[index] for index in range(len(graphs))]

    def _simulate(self, graphs: list[_CampaignGraph], node_count: int) -> npt.NDArray[np.float64]:
        positions = np.stack([self._initial_points(graph) for graph in graphs])
        offsets = [batch_index * node_count for batch_index in range(len(graphs))]
        sources = np.array(
            [
                offset + source
                for offset, graph in zip(offsets, graphs, strict=True)
                for source in graph.link_sources
            ],
            dtype=np.intp,
        )
        targets = np.array(
            [
                offset + target
                for offset, graph in zip(offsets, graphs, strict=True)
                for target in graph.link_targets
            ],
            dtype=np.intp,
        )
        ideal_distance = math.sqrt(1.0 / node_count)
        repulsion = _Repulsion(batch_size=len(graphs), node_count=node_count, ideal_distance=ideal_distance)
        temperature = _INITIAL_TEMPERATURE
        cooling = _INITIAL_TEMPERATURE / (self._iteration_count + 1)
        for _ in range(self._iteration_count):
            displacement = repulsion.push(positions)
            _add_attraction(displacement, positions, sources, targets, ideal_distance)
            displacement -= (_GRAVITY_RATIO * ideal_distance) * (
                positions - positions.mean(axis=1, keepdims=True)
            )
            length = np.sqrt(np.einsum("bnk,bnk->bn", displacement, displacement))[..., None]
            positions += displacement * np.minimum(1.0, temperature / np.maximum(length, _MIN_EXTENT))
            temperature -= cooling
        return positions

    def _initial_points(self, graph: _CampaignGraph) -> Points:
        campaign_seed = int(
            hashlib.sha256(graph.campaign_id.encode("utf-8")).hexdigest()[:_SEED_HEX_DIGITS], 16
        )
        generator = np.random.default_rng([self._seed, campaign_seed])
        return generator.random((graph.node_count, 2))


class _Repulsion:
    """Pushes every node away from every other node of its campaign with force k²/d, in row chunks."""

    def __init__(self, *, batch_size: int, node_count: int, ideal_distance: float) -> None:
        self._node_count = node_count
        self._ideal_distance = ideal_distance
        self._rows_per_chunk = max(1, min(node_count, _MAX_PAIRS_PER_CHUNK // (batch_size * node_count)))
        self._weights = np.empty((batch_size, self._rows_per_chunk, node_count), dtype=np.float32)

    def push(self, positions: npt.NDArray[np.float64]) -> npt.NDArray[np.float64]:
        centered = positions - positions.mean(axis=1, keepdims=True)
        x = centered[..., 0]
        y = centered[..., 1]
        squared_norms = x * x + y * y
        ones = np.ones_like(squared_norms)
        softening = _SOFTENING_RATIO * self._ideal_distance**2
        row_terms = np.stack([x, y, squared_norms + softening, ones], axis=2).astype(np.float32)
        column_terms = np.stack([-2.0 * x, -2.0 * y, ones, squared_norms], axis=1).astype(np.float32)
        weighted_terms = np.stack([x, y, ones], axis=1).astype(np.float32)
        displacement = np.empty_like(positions)
        for start in range(0, self._node_count, self._rows_per_chunk):
            stop = min(self._node_count, start + self._rows_per_chunk)
            weights = self._weights[:, : stop - start]
            np.einsum("brk,bkn->brn", row_terms[:, start:stop], column_terms, out=weights)
            np.reciprocal(weights, out=weights)
            row_indexes = np.arange(stop - start)
            weights[:, row_indexes, row_indexes + start] = 0.0
            sums = np.einsum("brn,bkn->brk", weights, weighted_terms).astype(np.float64)
            displacement[:, start:stop] = centered[:, start:stop] * sums[..., 2:] - sums[..., :2]
        displacement *= self._ideal_distance**2
        return np.nan_to_num(displacement, copy=False, nan=0.0, posinf=0.0, neginf=0.0)


def _add_attraction(
    displacement: npt.NDArray[np.float64],
    positions: npt.NDArray[np.float64],
    sources: Indexes,
    targets: Indexes,
    ideal_distance: float,
) -> None:
    flat_displacement = displacement.reshape(-1, 2)
    flat_positions = positions.reshape(-1, 2)
    delta = flat_positions[sources] - flat_positions[targets]
    distance = np.sqrt(np.einsum("ek,ek->e", delta, delta))
    pull = delta * (distance / ideal_distance)[:, None]
    np.subtract.at(flat_displacement, sources, pull)
    np.add.at(flat_displacement, targets, pull)


def _fit_to_unit_square(points: Points) -> Points:
    low = points.min(axis=0)
    high = points.max(axis=0)
    half_extent = float((high - low).max()) / 2.0
    if half_extent < _MIN_EXTENT:
        return np.zeros_like(points)
    return (points - (low + high) / 2.0) / half_extent


def _pack_cells(node_counts: list[int]) -> list[_Cell]:
    if not node_counts:
        return []
    sides = [math.sqrt(node_count) for node_count in node_counts]
    row_width = max(*sides, math.sqrt(sum(side * side for side in sides)))
    placements: list[tuple[float, float, float]] = []
    x = y = row_height = total_width = 0.0
    for side in sides:
        if x > 0 and x + side > row_width + _MIN_EXTENT:
            y += row_height
            x = row_height = 0.0
        placements.append((x + side / 2.0, y + side / 2.0, side / 2.0))
        x += side
        row_height = max(row_height, side)
        total_width = max(total_width, x)
    total_height = y + row_height
    scale = 2.0 / max(total_width, total_height)
    return [
        _Cell(
            center_x=(center_x - total_width / 2.0) * scale,
            center_y=(total_height / 2.0 - center_y) * scale,
            half_size=half_size * scale,
        )
        for center_x, center_y, half_size in placements
    ]
