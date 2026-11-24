from collections import Counter
from collections.abc import Sequence
from datetime import datetime
from typing import Final

from phishing_radar.campaigns.models.campaign import SharedSignal, SignalKind
from phishing_radar.site import contract
from phishing_radar.site.defanged_free_text import defang_free_text
from phishing_radar.site.defanged_text import defang_ip_text
from phishing_radar.site.published_campaign import PublishedCampaign

LABEL_SEPARATOR: Final = " · "


def defang_signal_value(signal: SharedSignal) -> str:
    """A shared signal's value as safe text: IP addresses, and names inside titles or registrars, defanged."""
    return defang_ip_text(signal.value) if signal.kind is SignalKind.IP else defang_free_text(signal.value)


class CampaignsFileBuilder:
    """One record per published campaign, in the order ``select_published_campaigns`` gives them."""

    def __init__(self, generated_at: datetime) -> None:
        self._generated_at = generated_at

    def build(self, campaigns: Sequence[PublishedCampaign]) -> contract.CampaignsFile:
        return contract.CampaignsFile(
            generated_at=self._generated_at, campaigns=[_record(campaign) for campaign in campaigns]
        )


def _record(published: PublishedCampaign) -> contract.CampaignRecord:
    members = published.members
    return contract.CampaignRecord(
        campaign_id=published.campaign_id,
        label=_label(published),
        candidate_ids=[member.candidate_id for member in members],
        candidate_count=len(members),
        brand_ids=sorted({member.brand.id for member in members}),
        max_risk_score=published.max_risk_score,
        risk_level=published.risk_level,
        first_seen_at=min(member.candidate.first_seen_at for member in members),
        last_seen_at=max(member.candidate.last_seen_at for member in members),
        shared_signals=[
            contract.SharedSignal(
                kind=signal.kind, value=defang_signal_value(signal), candidate_count=len(signal.candidate_ids)
            )
            for signal in published.campaign.shared_signals
        ],
    )


def _label(published: PublishedCampaign) -> str:
    member_count_by_brand_name = Counter(member.brand.display_name for member in published.members)
    lead_brand_name = min(
        member_count_by_brand_name, key=lambda name: (-member_count_by_brand_name[name], name)
    )
    other_brand_count = len(member_count_by_brand_name) - 1
    brand_text = f"{lead_brand_name} +{other_brand_count}" if other_brand_count else lead_brand_name
    return f"{brand_text}{LABEL_SEPARATOR}{len(published.members)} domains"
