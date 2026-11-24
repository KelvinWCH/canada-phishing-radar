from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from phishing_radar.campaigns.models.campaign import (
    MIN_CAMPAIGN_SIZE,
    Campaign,
    CampaignId,
    SharedSignal,
    SignalKind,
)
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskThresholds
from phishing_radar.site.published_candidate import PublishedCandidate

_SIGNAL_KIND_ORDER: Final = {kind: index for index, kind in enumerate(SignalKind)}


@dataclass(frozen=True, slots=True, kw_only=True)
class PublishedCampaign:
    """A campaign as the site shows it."""

    campaign: Campaign
    members: tuple[PublishedCandidate, ...]
    max_risk_score: float
    risk_level: RiskLevel

    @property
    def campaign_id(self) -> CampaignId:
        return self.campaign.campaign_id


def select_published_campaigns(
    campaigns: Iterable[Campaign], candidates: Iterable[PublishedCandidate], thresholds: RiskThresholds
) -> list[PublishedCampaign]:
    """Campaigns that still link two or more published candidates, highest score first."""
    candidate_by_id = {candidate.candidate_id: candidate for candidate in candidates}
    published_by_id: dict[CampaignId, PublishedCampaign] = {}
    for campaign in sorted(campaigns, key=lambda item: (item.campaign_id, sorted(item.candidate_ids))):
        cut_campaign = _cut_to_published(campaign, candidate_by_id)
        if cut_campaign is None or cut_campaign.campaign_id in published_by_id:
            continue
        members = tuple(candidate_by_id[candidate_id] for candidate_id in sorted(cut_campaign.candidate_ids))
        max_risk_score = max(member.risk_score for member in members)
        published_by_id[cut_campaign.campaign_id] = PublishedCampaign(
            campaign=cut_campaign,
            members=members,
            max_risk_score=max_risk_score,
            risk_level=thresholds.level_for(max_risk_score),
        )
    return sorted(
        published_by_id.values(),
        key=lambda campaign: (-campaign.max_risk_score, -len(campaign.members), campaign.campaign_id),
    )


def build_campaign_id_by_candidate_id(
    campaigns: Sequence[PublishedCampaign],
) -> dict[CandidateId, CampaignId]:
    """Each published candidate's campaign."""
    campaign_id_by_candidate_id: dict[CandidateId, CampaignId] = {}
    for campaign in campaigns:
        for member in campaign.members:
            campaign_id_by_candidate_id.setdefault(member.candidate_id, campaign.campaign_id)
    return campaign_id_by_candidate_id


def _cut_to_published(
    campaign: Campaign, candidate_by_id: Mapping[CandidateId, PublishedCandidate]
) -> Campaign | None:
    published_ids = frozenset(
        candidate_id for candidate_id in campaign.candidate_ids if candidate_id in candidate_by_id
    )
    signals = [
        SharedSignal(kind=signal.kind, value=signal.value, candidate_ids=signal.candidate_ids & published_ids)
        for signal in campaign.shared_signals
        if len(signal.candidate_ids & published_ids) >= MIN_CAMPAIGN_SIZE
    ]
    if not signals:
        return None
    signals.sort(
        key=lambda signal: (_SIGNAL_KIND_ORDER[signal.kind], -len(signal.candidate_ids), signal.value)
    )
    member_ids = frozenset(candidate_id for signal in signals for candidate_id in signal.candidate_ids)
    return Campaign(campaign_id=campaign.campaign_id, candidate_ids=member_ids, shared_signals=tuple(signals))
