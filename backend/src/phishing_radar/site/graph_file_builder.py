import math
from collections.abc import Iterator, Mapping, Sequence
from datetime import datetime
from typing import Final

from phishing_radar.campaigns.interfaces.graph_layout import GraphLayout, NodePosition
from phishing_radar.campaigns.models.campaign import CampaignId, SharedSignal
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.site import contract
from phishing_radar.site.campaigns_file_builder import defang_signal_value
from phishing_radar.site.defanged_text import defang_domain_name
from phishing_radar.site.published_campaign import PublishedCampaign
from phishing_radar.site.published_candidate import PublishedCandidate

CANDIDATE_NODE_BASE_SIZE: Final = 2.0
CANDIDATE_NODE_SIZE_PER_SCORE: Final = 8.0
SIGNAL_NODE_BASE_SIZE: Final = 2.0
SIGNAL_NODE_SIZE_PER_CANDIDATE: Final = 0.5
MAX_NODE_SIZE: Final = 10.0
SIZE_DECIMALS: Final = 2
COORDINATE_DECIMALS: Final = 4


class GraphFileBuilder:
    """Places each published campaign's candidates and signals where the graph layout puts them."""

    def __init__(self, *, graph_layout: GraphLayout, generated_at: datetime) -> None:
        self._graph_layout = graph_layout
        self._generated_at = generated_at

    def build(self, campaigns: Sequence[PublishedCampaign]) -> contract.GraphFile:
        position_by_node_id = self._positions(campaigns)
        node_by_id: dict[str, contract.GraphNode] = {}
        for campaign in campaigns:
            for node in _campaign_nodes(campaign, position_by_node_id):
                node_by_id.setdefault(node.id, node)
        edge_by_key: dict[tuple[str, str], contract.GraphEdge] = {}
        for candidate_id, signal in _links(campaigns):
            if candidate_id in node_by_id and signal.node_id in node_by_id:
                edge = contract.GraphEdge(source=candidate_id, target=signal.node_id, kind=signal.kind)
                edge_by_key.setdefault((edge.source, edge.target), edge)
        return contract.GraphFile(
            generated_at=self._generated_at, nodes=list(node_by_id.values()), edges=list(edge_by_key.values())
        )

    def _positions(self, campaigns: Sequence[PublishedCampaign]) -> dict[str, NodePosition]:
        positions = self._graph_layout.position_nodes([campaign.campaign for campaign in campaigns])
        return {
            position.node_id: position
            for position in positions
            if math.isfinite(position.x) and math.isfinite(position.y)
        }


def _campaign_nodes(
    campaign: PublishedCampaign, position_by_node_id: Mapping[str, NodePosition]
) -> Iterator[contract.GraphNode]:
    for member in campaign.members:
        position = position_by_node_id.get(member.candidate_id)
        if position is not None:
            yield _candidate_node(member, campaign.campaign_id, position)
    for signal in campaign.campaign.shared_signals:
        position = position_by_node_id.get(signal.node_id)
        if position is not None:
            yield _signal_node(signal, campaign.campaign_id, position)


def _candidate_node(
    member: PublishedCandidate, campaign_id: CampaignId, position: NodePosition
) -> contract.GraphNode:
    size = CANDIDATE_NODE_BASE_SIZE + CANDIDATE_NODE_SIZE_PER_SCORE * member.risk_score
    return contract.GraphNode(
        id=member.candidate_id,
        kind="candidate",
        label=defang_domain_name(member.candidate.domain_name),
        campaign_id=campaign_id,
        risk_level=member.risk_level,
        signal_kind=None,
        size=round(min(MAX_NODE_SIZE, size), SIZE_DECIMALS),
        x=round(position.x, COORDINATE_DECIMALS),
        y=round(position.y, COORDINATE_DECIMALS),
    )


def _signal_node(signal: SharedSignal, campaign_id: CampaignId, position: NodePosition) -> contract.GraphNode:
    size = SIGNAL_NODE_BASE_SIZE + SIGNAL_NODE_SIZE_PER_CANDIDATE * len(signal.candidate_ids)
    return contract.GraphNode(
        id=signal.node_id,
        kind="signal",
        label=defang_signal_value(signal),
        campaign_id=campaign_id,
        risk_level=None,
        signal_kind=signal.kind,
        size=round(min(MAX_NODE_SIZE, size), SIZE_DECIMALS),
        x=round(position.x, COORDINATE_DECIMALS),
        y=round(position.y, COORDINATE_DECIMALS),
    )


def _links(campaigns: Sequence[PublishedCampaign]) -> Iterator[tuple[CandidateId, SharedSignal]]:
    for campaign in campaigns:
        for signal in campaign.campaign.shared_signals:
            for candidate_id in sorted(signal.candidate_ids):
                yield candidate_id, signal
