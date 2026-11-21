from collections import defaultdict

from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.campaigns.content_delivery_network_ranges import ContentDeliveryNetworkRanges
from phishing_radar.campaigns.models.campaign import Campaign, SignalKind
from phishing_radar.campaigns.signal_graph_campaign_builder import (
    CAMPAIGN_ID_PREFIX,
    SignalGraphCampaignBuilder,
)
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.evidence.models.evidence import Evidence
from tests.unit.campaigns.example_candidates import (
    BRANDS,
    by_candidate_id,
    certificate_naming,
    combined,
    hosted_at,
    ids_of,
    make_candidates,
    showing,
)

CONTENT_DELIVERY_NETWORK_RANGES = ContentDeliveryNetworkRanges.parse("192.0.2.0/24\n")
CAP = 3

type Assignment = tuple[int | None, int | None]


def _builder() -> SignalGraphCampaignBuilder:
    return SignalGraphCampaignBuilder(
        CONTENT_DELIVERY_NETWORK_RANGES, brands=BRANDS, max_shared_candidate_count=CAP
    )


def _title(number: int) -> str:
    return f"Example Bank secure portal {number}"


def test_chained_signals_make_one_campaign() -> None:
    first, middle, last, loner = make_candidates(4)
    evidence = [
        hosted_at(first, "203.0.113.10"),
        combined(hosted_at(middle, "203.0.113.10"), showing(middle, title=_title(1))),
        showing(last, title=_title(1).upper()),
        hosted_at(loner, "203.0.113.99"),
    ]

    campaigns = _builder().build_campaigns([first, middle, last, loner], by_candidate_id(evidence), [])

    assert len(campaigns) == 1
    assert campaigns[0].candidate_ids == ids_of([first, middle, last])
    assert [signal.kind for signal in campaigns[0].shared_signals] == [SignalKind.IP, SignalKind.PAGE_TITLE]


def test_campaign_id_is_the_prefix_and_the_smallest_candidate_id() -> None:
    candidates = make_candidates(3)
    evidence = [hosted_at(candidate, "203.0.113.10") for candidate in candidates]

    campaigns = _builder().build_campaigns(candidates, by_candidate_id(evidence), [])

    assert [campaign.campaign_id for campaign in campaigns] == [f"cmp-{min(ids_of(candidates))}"]
    assert CAMPAIGN_ID_PREFIX == "cmp-"


def test_separate_groups_make_separate_campaigns_largest_first_then_by_id() -> None:
    candidates = make_candidates(7)
    ip_by_index = ["203.0.113.10"] * 2 + ["203.0.113.20"] * 3 + ["203.0.113.30"] * 2
    evidence = [hosted_at(candidate, ip) for candidate, ip in zip(candidates, ip_by_index, strict=True)]

    campaigns = _builder().build_campaigns(candidates, by_candidate_id(evidence), [])

    assert len(campaigns) == 3
    assert campaigns[0].candidate_ids == ids_of(candidates[2:5])
    assert {campaign.candidate_ids for campaign in campaigns[1:]} == {
        ids_of(candidates[:2]),
        ids_of(candidates[5:]),
    }
    assert campaigns[1].campaign_id < campaigns[2].campaign_id


def test_unlinked_candidates_are_in_no_campaign() -> None:
    candidates = make_candidates(3)
    evidence = [hosted_at(candidate, f"203.0.113.{index}") for index, candidate in enumerate(candidates)]

    assert _builder().build_campaigns(candidates, by_candidate_id(evidence), []) == []


def test_an_over_shared_value_does_not_merge_groups() -> None:
    candidates = make_candidates(4)
    evidence = [
        combined(hosted_at(candidate, "203.0.113.10"), showing(candidate, title=_title(index // 2)))
        for index, candidate in enumerate(candidates)
    ]

    campaigns = _builder().build_campaigns(candidates, by_candidate_id(evidence), [])

    assert {campaign.candidate_ids for campaign in campaigns} == {
        ids_of(candidates[:2]),
        ids_of(candidates[2:]),
    }
    assert all(
        signal.kind is SignalKind.PAGE_TITLE for campaign in campaigns for signal in campaign.shared_signals
    )


def test_a_content_delivery_network_address_does_not_merge_groups() -> None:
    first, second, bystander = make_candidates(3)
    evidence = [
        combined(hosted_at(first, "192.0.2.10"), showing(first, title=_title(1))),
        showing(second, title=_title(1)),
        hosted_at(bystander, "192.0.2.10"),
    ]

    campaigns = _builder().build_campaigns([first, second, bystander], by_candidate_id(evidence), [])

    assert [campaign.candidate_ids for campaign in campaigns] == [ids_of([first, second])]


def test_the_shipped_cloudflare_ranges_keep_cloudflare_addresses_from_linking() -> None:
    builder = SignalGraphCampaignBuilder(ContentDeliveryNetworkRanges.load_cloudflare(), brands=BRANDS)
    behind_cloudflare = make_candidates(2)
    self_hosted = make_candidates(2, top_level_domain="example")
    evidence = [hosted_at(candidate, "104.16.0.1") for candidate in behind_cloudflare] + [
        hosted_at(candidate, "203.0.113.10") for candidate in self_hosted
    ]

    campaigns = builder.build_campaigns([*behind_cloudflare, *self_hosted], by_candidate_id(evidence), [])

    assert [campaign.candidate_ids for campaign in campaigns] == [ids_of(self_hosted)]


def test_a_certificate_links_a_campaign_bigger_than_the_cap() -> None:
    candidates = make_candidates(CAP + 3)

    campaigns = _builder().build_campaigns(candidates, {}, [certificate_naming(candidates)])

    assert [campaign.candidate_ids for campaign in campaigns] == [ids_of(candidates)]


def test_campaigns_do_not_depend_on_input_order() -> None:
    candidates = make_candidates(8)
    evidence = [
        combined(
            hosted_at(candidate, f"203.0.113.{index // 2}"),
            showing(candidate, title=_title(index // 3)),
        )
        for index, candidate in enumerate(candidates)
    ]
    expected = _builder().build_campaigns(candidates, by_candidate_id(evidence), [])

    for step in (1, 3, 5):
        reordered_candidates = [*candidates[step:], *candidates[:step]][::-1]
        reordered_evidence = [*evidence[::step], *(item for item in evidence if item not in evidence[::step])]

        assert (
            _builder().build_campaigns(reordered_candidates, by_candidate_id(reordered_evidence), [])
            == expected
        )


def _evidence_for(candidate: Candidate, assignment: Assignment) -> Evidence | None:
    ip_number, title_number = assignment
    parts: list[Evidence] = []
    if ip_number is not None:
        parts.append(hosted_at(candidate, f"203.0.113.{ip_number}"))
    if title_number is not None:
        parts.append(showing(candidate, title=_title(title_number)))
    return combined(*parts) if parts else None


def _expected_groups(
    candidates: list[Candidate], assignments: list[Assignment]
) -> set[frozenset[CandidateId]]:
    members_by_value: defaultdict[tuple[str, int], set[int]] = defaultdict(set)
    for index, (ip_number, title_number) in enumerate(assignments):
        if ip_number is not None:
            members_by_value["ip", ip_number].add(index)
        if title_number is not None:
            members_by_value["title", title_number].add(index)
    neighbours_by_index: defaultdict[int, set[int]] = defaultdict(set)
    for members in members_by_value.values():
        if 2 <= len(members) <= CAP:
            for member in members:
                neighbours_by_index[member] |= members - {member}
    groups: set[frozenset[CandidateId]] = set()
    seen: set[int] = set()
    for start in sorted(neighbours_by_index):
        if start in seen:
            continue
        group = {start}
        frontier = [start]
        while frontier:
            for neighbour in neighbours_by_index[frontier.pop()] - group:
                group.add(neighbour)
                frontier.append(neighbour)
        seen |= group
        groups.add(frozenset(candidates[index].candidate_id for index in group))
    return groups


@given(
    st.lists(
        st.tuples(st.none() | st.integers(0, 4), st.none() | st.integers(0, 4)),
        max_size=14,
    )
)
def test_campaigns_are_the_connected_groups_of_candidates_sharing_rare_values(
    assignments: list[Assignment],
) -> None:
    candidates = make_candidates(len(assignments))
    evidence = [
        item
        for candidate, assignment in zip(candidates, assignments, strict=True)
        if (item := _evidence_for(candidate, assignment)) is not None
    ]

    campaigns = _builder().build_campaigns(candidates, by_candidate_id(evidence), [])

    assert {campaign.candidate_ids for campaign in campaigns} == _expected_groups(candidates, assignments)
    assert campaigns == sorted(campaigns, key=_size_then_id)
    for campaign in campaigns:
        assert campaign.campaign_id == f"{CAMPAIGN_ID_PREFIX}{min(campaign.candidate_ids)}"
        linked_ids = frozenset(
            candidate_id for signal in campaign.shared_signals for candidate_id in signal.candidate_ids
        )
        assert linked_ids == campaign.candidate_ids


def _size_then_id(campaign: Campaign) -> tuple[int, str]:
    return -len(campaign.candidate_ids), campaign.campaign_id
