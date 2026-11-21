import hashlib
import math
import time
from collections.abc import Sequence

import pytest

from phishing_radar.campaigns.force_graph_layout import COORDINATE_DECIMALS, ForceGraphLayout
from phishing_radar.campaigns.interfaces.graph_layout import NodePosition
from phishing_radar.campaigns.models.campaign import Campaign, CampaignId, SharedSignal, SignalKind
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.common.models.errors import ConfigurationError


def _candidate_id(label: str, number: int) -> CandidateId:
    return CandidateId(hashlib.sha256(f"{label}-{number}".encode()).hexdigest()[:12])


def _campaign(label: str, candidate_count: int, *, group_size: int = 2) -> Campaign:
    candidate_ids = [_candidate_id(label, number) for number in range(candidate_count)]
    signals = tuple(
        SharedSignal(
            kind=SignalKind.IP,
            value=f"{label} signal {start}",
            candidate_ids=frozenset(candidate_ids[start : start + group_size]),
        )
        for start in range(0, candidate_count - 1, group_size - 1)
        if len(candidate_ids[start : start + group_size]) >= 2
    )
    return Campaign(
        campaign_id=CampaignId(f"cmp-{min(candidate_ids)}"),
        candidate_ids=frozenset(candidate_ids),
        shared_signals=signals,
    )


def _node_ids(campaign: Campaign) -> set[str]:
    return {*campaign.candidate_ids, *(signal.node_id for signal in campaign.shared_signals)}


def _node_count(campaign: Campaign) -> int:
    return len(campaign.candidate_ids) + len(campaign.shared_signals)


def _by_node_id(positions: Sequence[NodePosition]) -> dict[str, NodePosition]:
    return {position.node_id: position for position in positions}


CAMPAIGNS = [
    _campaign("alpha", 12),
    _campaign("beta", 6, group_size=3),
    _campaign("gamma", 2),
    _campaign("delta", 30),
]


def test_every_candidate_and_signal_node_gets_exactly_one_position() -> None:
    positions = ForceGraphLayout().position_nodes(CAMPAIGNS)

    node_ids = [position.node_id for position in positions]
    assert len(node_ids) == len(set(node_ids))
    assert set(node_ids) == {node_id for campaign in CAMPAIGNS for node_id in _node_ids(campaign)}


def test_positions_are_finite_rounded_and_within_the_unit_square() -> None:
    positions = ForceGraphLayout().position_nodes(CAMPAIGNS)

    for position in positions:
        for coordinate in (position.x, position.y):
            assert math.isfinite(coordinate)
            assert -1.0 <= coordinate <= 1.0
            assert round(coordinate, COORDINATE_DECIMALS) == coordinate


def test_the_layout_is_the_same_every_time() -> None:
    first = ForceGraphLayout().position_nodes(CAMPAIGNS)
    second = ForceGraphLayout().position_nodes(CAMPAIGNS)

    assert first == second


def test_the_layout_does_not_depend_on_campaign_or_signal_order() -> None:
    reordered = [
        Campaign(
            campaign_id=campaign.campaign_id,
            candidate_ids=campaign.candidate_ids,
            shared_signals=tuple(reversed(campaign.shared_signals)),
        )
        for campaign in reversed(CAMPAIGNS)
    ]

    assert _by_node_id(ForceGraphLayout().position_nodes(reordered)) == _by_node_id(
        ForceGraphLayout().position_nodes(CAMPAIGNS)
    )


def test_another_seed_gives_another_layout() -> None:
    default = _by_node_id(ForceGraphLayout().position_nodes(CAMPAIGNS))
    reseeded = _by_node_id(ForceGraphLayout(seed=8).position_nodes(CAMPAIGNS))

    assert default.keys() == reseeded.keys()
    assert default != reseeded


def test_campaigns_occupy_separate_areas() -> None:
    position_by_node_id = _by_node_id(ForceGraphLayout().position_nodes(CAMPAIGNS))
    boxes: list[tuple[float, float, float, float]] = []
    for campaign in CAMPAIGNS:
        xs = [position_by_node_id[node_id].x for node_id in _node_ids(campaign)]
        ys = [position_by_node_id[node_id].y for node_id in _node_ids(campaign)]
        boxes.append((min(xs), max(xs), min(ys), max(ys)))

    for index, (left, right, bottom, top) in enumerate(boxes):
        for other_left, other_right, other_bottom, other_top in boxes[index + 1 :]:
            assert right < other_left or other_right < left or top < other_bottom or other_top < bottom


def test_a_campaign_spreads_its_nodes_apart() -> None:
    positions = ForceGraphLayout().position_nodes([_campaign("alpha", 12)])

    points = [(position.x, position.y) for position in positions]
    closest = min(
        math.dist(point, other) for index, point in enumerate(points) for other in points[index + 1 :]
    )
    assert closest > 0.01


def test_the_node_cap_leaves_out_the_smallest_campaigns_first() -> None:
    largest, middle, smallest = _campaign("large", 6), _campaign("middle", 4), _campaign("small", 2)
    cap = _node_count(largest) + _node_count(middle)

    positions = ForceGraphLayout(max_node_count=cap).position_nodes([smallest, middle, largest])

    assert {position.node_id for position in positions} == _node_ids(largest) | _node_ids(middle)


def test_a_campaign_bigger_than_the_cap_is_left_out_and_smaller_ones_still_fit() -> None:
    huge, small = _campaign("huge", 40), _campaign("small", 3)

    positions = ForceGraphLayout(max_node_count=20).position_nodes([huge, small])

    assert {position.node_id for position in positions} == _node_ids(small)


def test_no_campaigns_means_no_positions() -> None:
    assert ForceGraphLayout().position_nodes([]) == []


def test_a_node_in_two_campaigns_is_placed_once() -> None:
    shared_id = _candidate_id("shared", 0)
    campaigns = [
        Campaign(
            campaign_id=CampaignId(f"cmp-{label}"),
            candidate_ids=frozenset({shared_id, _candidate_id(label, 1)}),
            shared_signals=(
                SharedSignal(
                    kind=SignalKind.PAGE_TITLE,
                    value=f"{label} title",
                    candidate_ids=frozenset({shared_id, _candidate_id(label, 1)}),
                ),
            ),
        )
        for label in ("first", "second")
    ]

    positions = ForceGraphLayout().position_nodes(campaigns)

    assert [position.node_id for position in positions].count(shared_id) == 1
    assert len(positions) == 5


@pytest.mark.parametrize(("max_node_count", "iteration_count"), [(0, 50), (3000, 0)])
def test_settings_that_place_nothing_are_configuration_errors(
    max_node_count: int, iteration_count: int
) -> None:
    with pytest.raises(ConfigurationError):
        ForceGraphLayout(max_node_count=max_node_count, iteration_count=iteration_count)


def test_three_thousand_nodes_in_one_campaign_take_under_five_seconds() -> None:
    campaign = _campaign("giant", 2000, group_size=3)
    assert _node_count(campaign) == 3000

    started = time.process_time()
    positions = ForceGraphLayout().position_nodes([campaign])
    elapsed_seconds = time.process_time() - started

    assert len(positions) == 3000
    assert elapsed_seconds < 5.0


def test_three_thousand_nodes_in_many_small_campaigns_take_under_five_seconds() -> None:
    campaigns = [_campaign(f"small{number}", 2) for number in range(1000)]

    started = time.process_time()
    positions = ForceGraphLayout().position_nodes(campaigns)
    elapsed_seconds = time.process_time() - started

    assert len(positions) == 3000
    assert elapsed_seconds < 5.0
