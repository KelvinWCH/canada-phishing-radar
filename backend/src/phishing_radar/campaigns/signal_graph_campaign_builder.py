from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from typing import Final, override

from phishing_radar.brands.models.brand import Brand
from phishing_radar.campaigns.content_delivery_network_ranges import ContentDeliveryNetworkRanges
from phishing_radar.campaigns.interfaces.campaign_builder import CampaignBuilder
from phishing_radar.campaigns.models.campaign import Campaign, CampaignId, SharedSignal
from phishing_radar.campaigns.shared_signal_finder import (
    DEFAULT_MAX_SHARED_CANDIDATE_COUNT,
    SharedSignalFinder,
)
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.evidence.models.evidence import Evidence

CAMPAIGN_ID_PREFIX: Final = "cmp-"


class SignalGraphCampaignBuilder(CampaignBuilder):
    """Links candidates through the signals they share and makes each connected group a campaign."""

    def __init__(
        self,
        content_delivery_network_ranges: ContentDeliveryNetworkRanges,
        *,
        brands: Sequence[Brand],
        max_shared_candidate_count: int = DEFAULT_MAX_SHARED_CANDIDATE_COUNT,
    ) -> None:
        self._signal_finder = SharedSignalFinder(
            content_delivery_network_ranges,
            brands=brands,
            max_shared_candidate_count=max_shared_candidate_count,
        )

    @override
    def build_campaigns(
        self,
        candidates: Sequence[Candidate],
        evidence_by_candidate_id: Mapping[CandidateId, Evidence],
        certificates: Sequence[Certificate],
    ) -> list[Campaign]:
        signals = self._signal_finder.find_shared_signals(candidates, evidence_by_candidate_id, certificates)
        groups = _CandidateGroups()
        for signal in signals:
            groups.join(signal.candidate_ids)
        signals_by_group: defaultdict[CandidateId, list[SharedSignal]] = defaultdict(list)
        for signal in signals:
            signals_by_group[groups.find(min(signal.candidate_ids))].append(signal)
        campaigns = [_campaign_from(group_signals) for group_signals in signals_by_group.values()]
        return sorted(campaigns, key=lambda campaign: (-len(campaign.candidate_ids), campaign.campaign_id))


def _campaign_from(signals: list[SharedSignal]) -> Campaign:
    candidate_ids = frozenset(candidate_id for signal in signals for candidate_id in signal.candidate_ids)
    return Campaign(
        campaign_id=CampaignId(f"{CAMPAIGN_ID_PREFIX}{min(candidate_ids)}"),
        candidate_ids=candidate_ids,
        shared_signals=tuple(signals),
    )


class _CandidateGroups:
    """Disjoint sets of candidate ids (union-find with path halving)."""

    def __init__(self) -> None:
        self._parent_by_id: dict[CandidateId, CandidateId] = {}

    def find(self, candidate_id: CandidateId) -> CandidateId:
        parent = self._parent_by_id.setdefault(candidate_id, candidate_id)
        while parent != candidate_id:
            grandparent = self._parent_by_id[parent]
            self._parent_by_id[candidate_id] = grandparent
            candidate_id, parent = parent, grandparent
        return candidate_id

    def join(self, candidate_ids: Iterable[CandidateId]) -> None:
        roots = sorted({self.find(candidate_id) for candidate_id in candidate_ids})
        for root in roots[1:]:
            self._parent_by_id[root] = roots[0]
